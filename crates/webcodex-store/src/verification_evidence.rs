//! Strictly INSERT-only immutable verification evidence (`wc-verify-tree-v1`).
//!
//! SQLite triggers installed by the schema enforce reviewer inequality,
//! row immutability, and referenced-delete protection even against
//! `INSERT OR REPLACE` (with `PRAGMA recursive_triggers = ON`).

use crate::{Database, StoreDomain};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use webcodex_core::control_plane::MAX_VERIFICATION_EVIDENCE_PER_TASK;
use webcodex_core::control_plane::{
    ReviewerVerdict, VerificationIgnoredPolicy, VerificationSnapshotAlgorithm,
    VerificationSnapshotCompleteness, VerificationVerdict,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationEvidenceRecord {
    pub evidence_id: String,
    pub task_id: String,
    pub attempt_id: String,
    pub attempt_fence: String,
    pub run_id: Option<String>,
    pub lease_id: Option<String>,
    pub runner_id: String,
    pub snapshot_algorithm: VerificationSnapshotAlgorithm,
    pub completeness: VerificationSnapshotCompleteness,
    pub ignored_policy: VerificationIgnoredPolicy,
    pub pre_head_sha: String,
    pub post_head_sha: String,
    pub live_head_sha: Option<String>,
    pub pre_tree_snapshot_sha256: String,
    pub post_tree_snapshot_sha256: String,
    pub live_tree_snapshot_sha256: Option<String>,
    pub pre_snapshot_json: Option<String>,
    pub post_snapshot_json: Option<String>,
    pub live_snapshot_json: Option<String>,
    pub diff_sha256: Option<String>,
    pub validation_summary_json: Option<String>,
    pub verdict: VerificationVerdict,
    pub reviewer_agent_id: Option<String>,
    pub reviewer_verdict: ReviewerVerdict,
    pub created_at_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewVerificationEvidence {
    pub task_id: String,
    pub attempt_id: String,
    pub attempt_fence: String,
    pub run_id: Option<String>,
    pub lease_id: Option<String>,
    pub runner_id: String,
    pub snapshot_algorithm: VerificationSnapshotAlgorithm,
    pub completeness: VerificationSnapshotCompleteness,
    pub ignored_policy: VerificationIgnoredPolicy,
    pub pre_head_sha: String,
    pub post_head_sha: String,
    pub live_head_sha: Option<String>,
    pub pre_tree_snapshot_sha256: String,
    pub post_tree_snapshot_sha256: String,
    pub live_tree_snapshot_sha256: Option<String>,
    pub pre_snapshot_json: Option<String>,
    pub post_snapshot_json: Option<String>,
    pub live_snapshot_json: Option<String>,
    pub diff_sha256: Option<String>,
    pub validation_summary_json: Option<String>,
    pub verdict: VerificationVerdict,
    pub reviewer_agent_id: Option<String>,
    pub reviewer_verdict: ReviewerVerdict,
}

const SELECT_COLUMNS: &str = "evidence_id, task_id, attempt_id, attempt_fence, run_id, lease_id, \
    runner_id, snapshot_algorithm, completeness, ignored_policy, pre_head_sha, post_head_sha, \
    live_head_sha, pre_tree_snapshot_sha256, post_tree_snapshot_sha256, live_tree_snapshot_sha256, \
    pre_snapshot_json, post_snapshot_json, live_snapshot_json, diff_sha256, \
    validation_summary_json, verdict, reviewer_agent_id, reviewer_verdict, created_at_unix_ms";

fn parse_completeness(
    value: &str,
    index: usize,
) -> rusqlite::Result<VerificationSnapshotCompleteness> {
    match value {
        "complete" => Ok(VerificationSnapshotCompleteness::Complete),
        "incomplete" => Ok(VerificationSnapshotCompleteness::Incomplete),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported verification completeness: {other}").into(),
        )),
    }
}

fn parse_algorithm(value: &str, index: usize) -> rusqlite::Result<VerificationSnapshotAlgorithm> {
    match value {
        "wc-verify-tree-v1" => Ok(VerificationSnapshotAlgorithm::WcVerifyTreeV1),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported verification snapshot algorithm: {other}").into(),
        )),
    }
}

fn parse_ignored_policy(value: &str, index: usize) -> rusqlite::Result<VerificationIgnoredPolicy> {
    VerificationIgnoredPolicy::parse(value).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported verification ignored policy: {value}").into(),
        )
    })
}

fn parse_verdict(value: &str, index: usize) -> rusqlite::Result<VerificationVerdict> {
    match value {
        "passed" => Ok(VerificationVerdict::Passed),
        "failed" => Ok(VerificationVerdict::Failed),
        "stale" => Ok(VerificationVerdict::Stale),
        "unproven" => Ok(VerificationVerdict::Unproven),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported verification verdict: {other}").into(),
        )),
    }
}

fn parse_reviewer_verdict(value: &str, index: usize) -> rusqlite::Result<ReviewerVerdict> {
    match value {
        "none" => Ok(ReviewerVerdict::None),
        "pending" => Ok(ReviewerVerdict::Pending),
        "approved" => Ok(ReviewerVerdict::Approved),
        "changes_requested" => Ok(ReviewerVerdict::ChangesRequested),
        "blocked" => Ok(ReviewerVerdict::Blocked),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported reviewer verdict: {other}").into(),
        )),
    }
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<VerificationEvidenceRecord> {
    Ok(VerificationEvidenceRecord {
        evidence_id: row.get(0)?,
        task_id: row.get(1)?,
        attempt_id: row.get(2)?,
        attempt_fence: row.get(3)?,
        run_id: row.get(4)?,
        lease_id: row.get(5)?,
        runner_id: row.get(6)?,
        snapshot_algorithm: parse_algorithm(&row.get::<_, String>(7)?, 7)?,
        completeness: parse_completeness(&row.get::<_, String>(8)?, 8)?,
        ignored_policy: parse_ignored_policy(&row.get::<_, String>(9)?, 9)?,
        pre_head_sha: row.get(10)?,
        post_head_sha: row.get(11)?,
        live_head_sha: row.get(12)?,
        pre_tree_snapshot_sha256: row.get(13)?,
        post_tree_snapshot_sha256: row.get(14)?,
        live_tree_snapshot_sha256: row.get(15)?,
        pre_snapshot_json: row.get(16)?,
        post_snapshot_json: row.get(17)?,
        live_snapshot_json: row.get(18)?,
        diff_sha256: row.get(19)?,
        validation_summary_json: row.get(20)?,
        verdict: parse_verdict(&row.get::<_, String>(21)?, 21)?,
        reviewer_agent_id: row.get(22)?,
        reviewer_verdict: parse_reviewer_verdict(&row.get::<_, String>(23)?, 23)?,
        created_at_unix_ms: row.get(24)?,
    })
}

fn validate_nonempty(value: &str, label: &str, max_bytes: usize) -> anyhow::Result<()> {
    if value.trim().is_empty() || value.len() > max_bytes || value.contains('\0') {
        anyhow::bail!("invalid_verification_evidence_{label}");
    }
    Ok(())
}

fn validate_optional_json(
    value: Option<&str>,
    label: &str,
    max_chars: usize,
) -> anyhow::Result<()> {
    if let Some(value) = value {
        if value.chars().count() > max_chars {
            anyhow::bail!("invalid_verification_evidence_{label}");
        }
    }
    Ok(())
}

impl Database {
    /// Strictly inserts one new immutable evidence row. Never uses
    /// `INSERT OR REPLACE`; the schema triggers reject mutation/deletion and
    /// reviewer self-review.
    pub fn record_verification_evidence(
        &self,
        input: &NewVerificationEvidence,
        now: i64,
    ) -> anyhow::Result<VerificationEvidenceRecord> {
        validate_nonempty(&input.task_id, "task_id", 256)?;
        validate_nonempty(&input.attempt_id, "attempt_id", 256)?;
        validate_nonempty(&input.attempt_fence, "attempt_fence", 256)?;
        validate_nonempty(&input.runner_id, "runner_id", 256)?;
        validate_nonempty(&input.pre_head_sha, "pre_head_sha", 256)?;
        validate_nonempty(&input.post_head_sha, "post_head_sha", 256)?;
        validate_nonempty(
            &input.pre_tree_snapshot_sha256,
            "pre_tree_snapshot_sha256",
            256,
        )?;
        validate_nonempty(
            &input.post_tree_snapshot_sha256,
            "post_tree_snapshot_sha256",
            256,
        )?;
        if let Some(run_id) = input.run_id.as_deref() {
            validate_nonempty(run_id, "run_id", 256)?;
        }
        if let Some(lease_id) = input.lease_id.as_deref() {
            validate_nonempty(lease_id, "lease_id", 256)?;
        }
        if let Some(agent_id) = input.reviewer_agent_id.as_deref() {
            validate_nonempty(agent_id, "reviewer_agent_id", 256)?;
        }
        validate_optional_json(
            input.pre_snapshot_json.as_deref(),
            "pre_snapshot_json",
            16_384,
        )?;
        validate_optional_json(
            input.post_snapshot_json.as_deref(),
            "post_snapshot_json",
            16_384,
        )?;
        validate_optional_json(
            input.live_snapshot_json.as_deref(),
            "live_snapshot_json",
            16_384,
        )?;
        validate_optional_json(
            input.validation_summary_json.as_deref(),
            "validation_summary_json",
            65_536,
        )?;
        if input.verdict == webcodex_core::control_plane::VerificationVerdict::Passed {
            if input.completeness
                != webcodex_core::control_plane::VerificationSnapshotCompleteness::Complete
                || input.pre_head_sha != input.post_head_sha
                || input.pre_tree_snapshot_sha256 != input.post_tree_snapshot_sha256
            {
                anyhow::bail!("verification_evidence_passed_requires_complete_matching_snapshots");
            }
            if input
                .live_head_sha
                .as_deref()
                .is_some_and(|live| live != input.post_head_sha)
                || input
                    .live_tree_snapshot_sha256
                    .as_deref()
                    .is_some_and(|live| live != input.post_tree_snapshot_sha256)
            {
                anyhow::bail!("verification_evidence_live_snapshot_mismatch");
            }
        }
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let attempt_binding: Option<(String, String)> = transaction
            .query_row(
                "SELECT task_id, attempt_fence FROM wc_agent_task_attempts WHERE attempt_id = ?1",
                [input.attempt_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match attempt_binding {
            Some((task_id, attempt_fence))
                if task_id == input.task_id && attempt_fence == input.attempt_fence => {}
            _ => anyhow::bail!("verification_evidence_attempt_binding_mismatch"),
        }
        let existing: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM wc_task_verification_evidence WHERE task_id = ?1",
            [input.task_id.as_str()],
            |row| row.get(0),
        )?;
        if existing as usize >= MAX_VERIFICATION_EVIDENCE_PER_TASK {
            anyhow::bail!("verification_evidence_cap_exceeded");
        }
        let evidence_id = format!("wc_evidence_{}", uuid::Uuid::new_v4().simple());
        transaction.execute(
            "INSERT INTO wc_task_verification_evidence (
                evidence_id, task_id, attempt_id, attempt_fence, run_id, lease_id,
                runner_id, snapshot_algorithm, completeness, ignored_policy,
                pre_head_sha, post_head_sha, live_head_sha,
                pre_tree_snapshot_sha256, post_tree_snapshot_sha256, live_tree_snapshot_sha256,
                pre_snapshot_json, post_snapshot_json, live_snapshot_json, diff_sha256,
                validation_summary_json, verdict, reviewer_agent_id, reviewer_verdict,
                created_at_unix_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20,
                ?21, ?22, ?23, ?24, ?25
             )",
            params![
                evidence_id,
                input.task_id,
                input.attempt_id,
                input.attempt_fence,
                input.run_id,
                input.lease_id,
                input.runner_id,
                input.snapshot_algorithm.as_str(),
                input.completeness.as_str(),
                input.ignored_policy.as_str(),
                input.pre_head_sha,
                input.post_head_sha,
                input.live_head_sha,
                input.pre_tree_snapshot_sha256,
                input.post_tree_snapshot_sha256,
                input.live_tree_snapshot_sha256,
                input.pre_snapshot_json,
                input.post_snapshot_json,
                input.live_snapshot_json,
                input.diff_sha256,
                input.validation_summary_json,
                input.verdict.as_str(),
                input.reviewer_agent_id,
                input.reviewer_verdict.as_str(),
                now,
            ],
        )?;
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_task_verification_evidence WHERE evidence_id = ?1"
        );
        let record = transaction.query_row(&sql, params![evidence_id], map_row)?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn get_verification_evidence(
        &self,
        evidence_id: &str,
    ) -> anyhow::Result<Option<VerificationEvidenceRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_task_verification_evidence WHERE evidence_id = ?1"
        );
        Ok(conn
            .query_row(&sql, params![evidence_id], map_row)
            .optional()?)
    }

    pub fn latest_verification_evidence_for_attempt(
        &self,
        attempt_id: &str,
    ) -> anyhow::Result<Option<VerificationEvidenceRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_task_verification_evidence
             WHERE attempt_id = ?1 ORDER BY created_at_unix_ms DESC, evidence_id DESC LIMIT 1"
        );
        Ok(conn
            .query_row(&sql, params![attempt_id], map_row)
            .optional()?)
    }

    pub fn list_verification_evidence_for_task(
        &self,
        task_id: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<VerificationEvidenceRecord>> {
        let limit = limit.clamp(1, MAX_VERIFICATION_EVIDENCE_PER_TASK) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_task_verification_evidence
             WHERE task_id = ?1 ORDER BY created_at_unix_ms ASC, evidence_id ASC LIMIT ?2"
        );
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(params![task_id, limit], map_row)?;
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
    use rusqlite::params;

    fn seed_task(db: &Database, task_id: &str, assignee: Option<&str>) {
        let owner_agent = assignee.unwrap_or("agent-owner");
        db.conn_for_tests()
            .execute(
                "INSERT OR IGNORE INTO wc_agent_identities (
                    agent_id, owner_principal_kind, owner_principal_digest, handle,
                    display_name, description, specialty_labels_json, profile_revision,
                    created_at_unix_ms, updated_at_unix_ms, current_controller_generation
                 ) VALUES (?1, 'user', 'digest', ?1, ?1, '', '[]', 1, 1, 1, 0)",
                params![owner_agent],
            )
            .unwrap();
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_agent_tasks (
                    task_id, owner_principal_kind, owner_principal_digest, assignee_agent_id,
                    title, instruction, state, created_at_unix_ms, updated_at_unix_ms
                 ) VALUES (?1, 'user', 'digest', ?2, 'title', 'instruction', 'ready', 1, 1)",
                params![task_id, assignee],
            )
            .unwrap();
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_agent_task_attempts (
                    attempt_id, task_id, attempt_number, assignee_agent_id, state,
                    lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                    created_at_unix_ms, started_at_unix_ms
                 ) VALUES ('wc_agent_task_attempt_test', ?1, 1, ?2, 'active', 999999, 'fence', 1, 1, 1)",
                params![task_id, owner_agent],
            )
            .unwrap();
    }

    fn evidence(task_id: &str, reviewer: Option<&str>) -> NewVerificationEvidence {
        NewVerificationEvidence {
            task_id: task_id.to_string(),
            attempt_id: "wc_agent_task_attempt_test".to_string(),
            attempt_fence: "fence".to_string(),
            run_id: None,
            lease_id: None,
            runner_id: "runner-1".to_string(),
            snapshot_algorithm: VerificationSnapshotAlgorithm::WcVerifyTreeV1,
            completeness: VerificationSnapshotCompleteness::Complete,
            ignored_policy: VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
            pre_head_sha: "a".repeat(40),
            post_head_sha: "a".repeat(40),
            live_head_sha: None,
            pre_tree_snapshot_sha256: "b".repeat(64),
            post_tree_snapshot_sha256: "b".repeat(64),
            live_tree_snapshot_sha256: None,
            pre_snapshot_json: Some("{}".to_string()),
            post_snapshot_json: Some("{}".to_string()),
            live_snapshot_json: None,
            diff_sha256: None,
            validation_summary_json: Some("{}".to_string()),
            verdict: VerificationVerdict::Passed,
            reviewer_agent_id: reviewer.map(str::to_string),
            reviewer_verdict: ReviewerVerdict::None,
        }
    }

    #[test]
    fn passed_evidence_requires_complete_matching_live_snapshots_and_pending_review_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("evidence-passed.db")).unwrap();
        seed_task(&db, "task-passed", Some("agent-owner"));
        let mut incomplete = evidence("task-passed", None);
        incomplete.completeness = VerificationSnapshotCompleteness::Incomplete;
        assert!(db
            .record_verification_evidence(&incomplete, 100)
            .unwrap_err()
            .to_string()
            .contains("verification_evidence_passed_requires_complete_matching_snapshots"));

        let mut mismatched = evidence("task-passed", None);
        mismatched.post_tree_snapshot_sha256 = "c".repeat(64);
        assert!(db
            .record_verification_evidence(&mismatched, 101)
            .unwrap_err()
            .to_string()
            .contains("verification_evidence_passed_requires_complete_matching_snapshots"));

        let mut live_mismatch = evidence("task-passed", None);
        live_mismatch.live_head_sha = Some("d".repeat(40));
        assert!(db
            .record_verification_evidence(&live_mismatch, 102)
            .unwrap_err()
            .to_string()
            .contains("verification_evidence_live_snapshot_mismatch"));

        let mut pending_review = evidence("task-passed", None);
        pending_review.reviewer_verdict = ReviewerVerdict::Pending;
        pending_review.live_head_sha = Some("a".repeat(40));
        pending_review.live_tree_snapshot_sha256 = Some("b".repeat(64));
        let stored = db
            .record_verification_evidence(&pending_review, 103)
            .unwrap();
        assert_eq!(stored.reviewer_verdict, ReviewerVerdict::Pending);
        assert_eq!(stored.verdict, VerificationVerdict::Passed);
    }

    #[test]
    fn verification_evidence_is_insert_only_and_triggers_block_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("evidence.db")).unwrap();
        seed_task(&db, "task-1", Some("agent-owner"));
        let first = db
            .record_verification_evidence(&evidence("task-1", None), 100)
            .unwrap();
        let second = db
            .record_verification_evidence(&evidence("task-1", None), 101)
            .unwrap();
        assert_ne!(first.evidence_id, second.evidence_id);
        assert_eq!(
            db.latest_verification_evidence_for_attempt("wc_agent_task_attempt_test")
                .unwrap()
                .unwrap()
                .evidence_id,
            second.evidence_id
        );
        assert_eq!(
            db.get_verification_evidence(&first.evidence_id)
                .unwrap()
                .unwrap()
                .verdict,
            VerificationVerdict::Passed
        );

        // Self-review is rejected by the BEFORE INSERT trigger.
        let self_review = db
            .record_verification_evidence(&evidence("task-1", Some("agent-owner")), 102)
            .unwrap_err()
            .to_string();
        assert!(
            self_review.contains("verification_self_review_forbidden"),
            "{self_review}"
        );
        // An independent reviewer is accepted.
        let reviewed = db
            .record_verification_evidence(&evidence("task-1", Some("agent-reviewer")), 103)
            .unwrap();
        assert_eq!(
            reviewed.reviewer_agent_id.as_deref(),
            Some("agent-reviewer")
        );

        // Direct UPDATE/DELETE fail closed.
        let update_err = db
            .conn_for_tests()
            .execute(
                "UPDATE wc_task_verification_evidence SET verdict = 'failed' WHERE evidence_id = ?1",
                params![first.evidence_id],
            )
            .unwrap_err()
            .to_string();
        assert!(
            update_err.contains("verification_evidence_immutable"),
            "{update_err}"
        );

        db.conn_for_tests()
            .execute(
                "UPDATE wc_agent_tasks SET verification_evidence_id = ?2 WHERE task_id = ?1",
                params!["task-1", first.evidence_id],
            )
            .unwrap();
        let delete_err = db
            .conn_for_tests()
            .execute(
                "DELETE FROM wc_task_verification_evidence WHERE evidence_id = ?1",
                params![first.evidence_id],
            )
            .unwrap_err()
            .to_string();
        assert!(
            delete_err.contains("verification_evidence_referenced"),
            "{delete_err}"
        );

        // INSERT OR REPLACE on an UNREFERENCED row fails the BEFORE INSERT
        // insert-only trigger and preserves the original row.
        let replace_unreferenced = db
            .conn_for_tests()
            .execute(
                "INSERT OR REPLACE INTO wc_task_verification_evidence (
                    evidence_id, task_id, attempt_id, attempt_fence, runner_id,
                    snapshot_algorithm, completeness, ignored_policy,
                    pre_head_sha, post_head_sha, pre_tree_snapshot_sha256,
                    post_tree_snapshot_sha256, verdict, reviewer_verdict,
                    created_at_unix_ms
                 ) VALUES (?1, 'task-1', 'wc_agent_task_attempt_test', 'fence', 'runner-1',
                    'wc-verify-tree-v1', 'complete', 'exclude_build_caches_only',
                    ?2, ?2, ?3, ?3, 'failed', 'none', 999)",
                params![second.evidence_id, "c".repeat(40), "d".repeat(64)],
            )
            .unwrap_err()
            .to_string();
        assert!(
            replace_unreferenced.contains("verification_evidence_immutable"),
            "{replace_unreferenced}"
        );
        assert_eq!(
            db.get_verification_evidence(&second.evidence_id)
                .unwrap()
                .unwrap()
                .verdict,
            VerificationVerdict::Passed
        );

        // INSERT OR REPLACE cannot bypass the referenced-row protection even
        // with recursive_triggers OFF (fresh raw connection): the BEFORE
        // INSERT guard aborts before SQLite conflict resolution can delete it.
        let raw = rusqlite::Connection::open(dir.path().join("evidence.db")).unwrap();
        raw.pragma_update(None, "recursive_triggers", "OFF")
            .unwrap();
        let replace_referenced = raw
            .execute(
                "INSERT OR REPLACE INTO wc_task_verification_evidence (
                    evidence_id, task_id, attempt_id, attempt_fence, runner_id,
                    snapshot_algorithm, completeness, ignored_policy,
                    pre_head_sha, post_head_sha, pre_tree_snapshot_sha256,
                    post_tree_snapshot_sha256, verdict, reviewer_verdict,
                    created_at_unix_ms
                 ) VALUES (?1, 'task-1', 'wc_agent_task_attempt_test', 'fence', 'runner-1',
                    'wc-verify-tree-v1', 'complete', 'exclude_build_caches_only',
                    ?2, ?2, ?3, ?3, 'failed', 'none', 999)",
                params![first.evidence_id, "c".repeat(40), "d".repeat(64)],
            )
            .unwrap_err()
            .to_string();
        assert!(
            replace_referenced.contains("verification_evidence_immutable"),
            "{replace_referenced}"
        );
        assert_eq!(
            db.get_verification_evidence(&first.evidence_id)
                .unwrap()
                .unwrap()
                .verdict,
            VerificationVerdict::Passed
        );

        // Recording evidence requires a real matching task/attempt/fence.
        let mut missing_binding = evidence("task-1", None);
        missing_binding.attempt_fence = "wrong-fence".to_string();
        let mismatch = db
            .record_verification_evidence(&missing_binding, 150)
            .unwrap_err()
            .to_string();
        assert!(
            mismatch.contains("verification_evidence_attempt_binding_mismatch"),
            "{mismatch}"
        );

        // Cap is 32 per task.
        for index in 0..(MAX_VERIFICATION_EVIDENCE_PER_TASK - 3) {
            db.record_verification_evidence(&evidence("task-1", None), 200 + index as i64)
                .unwrap();
        }
        let cap_err = db
            .record_verification_evidence(&evidence("task-1", None), 999)
            .unwrap_err()
            .to_string();
        assert!(
            cap_err.contains("verification_evidence_cap_exceeded"),
            "{cap_err}"
        );
    }
}
