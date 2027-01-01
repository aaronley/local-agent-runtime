//! Durable one-shot human approval ledger.

use crate::{Database, StoreDomain};
use anyhow::{ensure, Context};
use rusqlite::{params, OptionalExtension, Row};
use webcodex_core::security_plane::{
    is_valid_approval_id, ApprovalStatus, HighRiskClass, HumanApprovalRecord,
};
use webcodex_core::sensitive_text::redact_sensitive_content;

pub const DEFAULT_APPROVAL_TTL_SECS: i64 = 900;
pub const MAX_APPROVAL_TTL_SECS: i64 = 86_400;
pub const MAX_ACTION_SUMMARY_BYTES: usize = 256;
pub const APPROVAL_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
pub const MAX_APPROVAL_LIST_LIMIT: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPendingApproval {
    pub requester_principal: String,
    pub project: Option<String>,
    pub tool_name: String,
    pub risk_class: HighRiskClass,
    pub action_summary: String,
    pub execution_binding_hash: String,
    pub policy_epoch: u64,
    pub workflow_session_id: Option<String>,
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalStoreError {
    InvalidApprovalId,
    InvalidStatus,
    NotFound,
    NotPending,
    Expired,
    InvalidTransition,
}

impl ApprovalStoreError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidApprovalId => "invalid_approval_id",
            Self::InvalidStatus => "invalid_approval_status",
            Self::NotFound => "approval_not_found",
            Self::NotPending => "approval_not_pending",
            Self::Expired => "approval_expired",
            Self::InvalidTransition => "approval_invalid_transition",
        }
    }
}

impl std::fmt::Display for ApprovalStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for ApprovalStoreError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalConsumeError {
    NotFound,
    NotApproved,
    AlreadyConsumed,
    Expired,
    BindingMismatch,
    PrincipalMismatch,
    OutcomeMutationRejected,
}

impl ApprovalConsumeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "approval_not_found",
            Self::NotApproved => "approval_not_approved",
            Self::AlreadyConsumed => "approval_already_consumed",
            Self::Expired => "approval_expired",
            Self::BindingMismatch => "approval_binding_mismatch",
            Self::PrincipalMismatch => "approval_principal_mismatch",
            Self::OutcomeMutationRejected => "approval_outcome_rejected",
        }
    }
}

impl std::fmt::Display for ApprovalConsumeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for ApprovalConsumeError {}

pub fn bound_redacted_action_summary(raw: &str) -> String {
    let redacted = redact_sensitive_content(raw).text;
    let mut out = String::new();
    for ch in redacted.chars() {
        if out.len() + ch.len_utf8() > MAX_ACTION_SUMMARY_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

fn parse_status(value: &str) -> anyhow::Result<ApprovalStatus> {
    match value {
        "pending" => Ok(ApprovalStatus::Pending),
        "approved" => Ok(ApprovalStatus::Approved),
        "denied" => Ok(ApprovalStatus::Denied),
        "expired" => Ok(ApprovalStatus::Expired),
        "consumed" => Ok(ApprovalStatus::Consumed),
        "revoked" => Ok(ApprovalStatus::Revoked),
        other => anyhow::bail!("unknown approval status: {other}"),
    }
}

fn status_as_str(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Approved => "approved",
        ApprovalStatus::Denied => "denied",
        ApprovalStatus::Expired => "expired",
        ApprovalStatus::Consumed => "consumed",
        ApprovalStatus::Revoked => "revoked",
    }
}

fn parse_risk_class(value: &str) -> anyhow::Result<HighRiskClass> {
    match value {
        "protected_path_write" => Ok(HighRiskClass::ProtectedPathWrite),
        "destructive_mutation" => Ok(HighRiskClass::DestructiveMutation),
        "release_or_external_push" => Ok(HighRiskClass::ReleaseOrExternalPush),
        "external_account_write" => Ok(HighRiskClass::ExternalAccountWrite),
        "sensitive_data_access" => Ok(HighRiskClass::SensitiveDataAccess),
        "network_or_credential_expansion" => Ok(HighRiskClass::NetworkOrCredentialExpansion),
        "security_policy_mutation" => Ok(HighRiskClass::SecurityPolicyMutation),
        other => anyhow::bail!("unknown approval risk class: {other}"),
    }
}

fn map_row(row: &Row<'_>) -> rusqlite::Result<HumanApprovalRecord> {
    let status_raw: String = row.get(1)?;
    let risk_raw: String = row.get(5)?;
    let status = parse_status(&status_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        )
    })?;
    let risk_class = parse_risk_class(&risk_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        )
    })?;
    let policy_epoch: i64 = row.get(8)?;
    Ok(HumanApprovalRecord {
        approval_id: row.get(0)?,
        status,
        requester_principal: row.get(2)?,
        project: row.get(3)?,
        tool_name: row.get(4)?,
        risk_class,
        action_summary: row.get(6)?,
        execution_binding_hash: row.get(7)?,
        policy_epoch: policy_epoch.max(0) as u64,
        workflow_session_id: row.get(9)?,
        approver_principal: row.get(10)?,
        approver_kind: row.get(11)?,
        approver_channel: row.get(12)?,
        approver_peer_ip: row.get(13)?,
        decision_reason: row.get(14)?,
        created_at: row.get(15)?,
        expires_at: row.get(16)?,
        decided_at: row.get(17)?,
        consumed_at: row.get(18)?,
        execution_outcome: row.get(19)?,
    })
}

const SELECT_COLUMNS: &str = "approval_id, status, requester_principal, project, tool_name, \
    risk_class, action_summary, execution_binding_hash, policy_epoch, workflow_session_id, \
    approver_principal, approver_kind, approver_channel, approver_peer_ip, decision_reason, \
    created_at, expires_at, decided_at, consumed_at, execution_outcome";

impl Database {
    pub fn create_or_reuse_pending_approval(
        &self,
        input: &NewPendingApproval,
        now: i64,
    ) -> anyhow::Result<HumanApprovalRecord> {
        ensure!(
            !input.requester_principal.trim().is_empty(),
            "requester_principal must not be empty"
        );
        ensure!(
            !input.tool_name.trim().is_empty(),
            "tool_name must not be empty"
        );
        ensure!(
            !input.execution_binding_hash.trim().is_empty(),
            "execution_binding_hash must not be empty"
        );
        let ttl = input.ttl_secs.unwrap_or(DEFAULT_APPROVAL_TTL_SECS);
        ensure!(
            (1..=MAX_APPROVAL_TTL_SECS).contains(&ttl),
            "approval ttl out of bounds"
        );
        let project = input
            .project
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let summary = bound_redacted_action_summary(&input.action_summary);
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT approval_id FROM human_approvals
                 WHERE status = 'pending' AND requester_principal = ?1
                   AND tool_name = ?2
                   AND COALESCE(project, '') = COALESCE(?3, '')
                   AND execution_binding_hash = ?4
                   AND policy_epoch = ?5
                   AND expires_at > ?6
                 ORDER BY created_at DESC LIMIT 1",
                params![
                    input.requester_principal,
                    input.tool_name,
                    project,
                    input.execution_binding_hash,
                    input.policy_epoch as i64,
                    now
                ],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(approval_id) = existing {
            let sql =
                format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
            let record = tx.query_row(&sql, params![approval_id], map_row)?;
            tx.commit()?;
            return Ok(record);
        }
        let approval_id = format!("wc_appr_{}", uuid::Uuid::new_v4().simple());
        debug_assert!(is_valid_approval_id(&approval_id));
        let expires_at = now.checked_add(ttl).context("approval expiry overflow")?;
        tx.execute(
            "INSERT INTO human_approvals (approval_id, status, requester_principal, project,
                tool_name, risk_class, action_summary, execution_binding_hash, policy_epoch,
                workflow_session_id, created_at, expires_at)
             VALUES (?1, 'pending', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                approval_id,
                input.requester_principal.trim(),
                project,
                input.tool_name.trim(),
                input.risk_class.as_str(),
                summary,
                input.execution_binding_hash,
                input.policy_epoch as i64,
                input.workflow_session_id,
                now,
                expires_at
            ],
        )?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        let record = tx.query_row(&sql, params![approval_id], map_row)?;
        tx.commit()?;
        Ok(record)
    }

    pub fn get_approval(&self, approval_id: &str) -> anyhow::Result<Option<HumanApprovalRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        Ok(conn
            .query_row(&sql, params![approval_id], map_row)
            .optional()?)
    }

    pub fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
        project: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<HumanApprovalRecord>> {
        let limit = limit.clamp(1, MAX_APPROVAL_LIST_LIMIT) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let status_filter = status.map(status_as_str);
        let project = project.map(str::trim).filter(|value| !value.is_empty());
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM human_approvals
             WHERE (?1 IS NULL OR status = ?1)
               AND (?2 IS NULL OR project = ?2)
             ORDER BY created_at DESC, approval_id DESC LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![status_filter, project, limit], map_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decide_approval(
        &self,
        approval_id: &str,
        approve: bool,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: Option<&str>,
        now: i64,
    ) -> anyhow::Result<Result<HumanApprovalRecord, ApprovalStoreError>> {
        if !is_valid_approval_id(approval_id) {
            return Ok(Err(ApprovalStoreError::InvalidApprovalId));
        }
        ensure!(
            !approver_principal.trim().is_empty()
                && !approver_kind.trim().is_empty()
                && !approver_channel.trim().is_empty(),
            "approver identity must be complete"
        );
        let reason: Option<String> = reason.map(|value| {
            value
                .chars()
                .filter(|ch| !ch.is_control())
                .take(256)
                .collect()
        });
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        let Some(record) = tx
            .query_row(&sql, params![approval_id], map_row)
            .optional()?
        else {
            return Ok(Err(ApprovalStoreError::NotFound));
        };
        if record.status != ApprovalStatus::Pending {
            return Ok(Err(ApprovalStoreError::NotPending));
        }
        if record.expires_at <= now {
            tx.execute(
                "UPDATE human_approvals SET status = 'expired' WHERE approval_id = ?1 AND status = 'pending'",
                params![approval_id],
            )?;
            tx.commit()?;
            return Ok(Err(ApprovalStoreError::Expired));
        }
        let next_status = if approve {
            ApprovalStatus::Approved
        } else {
            ApprovalStatus::Denied
        };
        let changed = tx.execute(
            "UPDATE human_approvals SET status = ?2, approver_principal = ?3, approver_kind = ?4,
                approver_channel = ?5, approver_peer_ip = ?6, decision_reason = ?7, decided_at = ?8
             WHERE approval_id = ?1 AND status = 'pending'",
            params![
                approval_id,
                status_as_str(next_status),
                approver_principal.trim(),
                approver_kind.trim(),
                approver_channel.trim(),
                approver_peer_ip,
                reason,
                now
            ],
        )?;
        if changed != 1 {
            return Ok(Err(ApprovalStoreError::NotPending));
        }
        let record = tx.query_row(&sql, params![approval_id], map_row)?;
        tx.commit()?;
        Ok(Ok(record))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revoke_approval(
        &self,
        approval_id: &str,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: &str,
        now: i64,
    ) -> anyhow::Result<Result<HumanApprovalRecord, ApprovalStoreError>> {
        if !is_valid_approval_id(approval_id) {
            return Ok(Err(ApprovalStoreError::InvalidApprovalId));
        }
        ensure!(
            !approver_principal.trim().is_empty()
                && !approver_kind.trim().is_empty()
                && !approver_channel.trim().is_empty(),
            "approver identity must be complete"
        );
        let reason: String = reason
            .chars()
            .filter(|ch| !ch.is_control())
            .take(256)
            .collect();
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        let Some(record) = tx
            .query_row(&sql, params![approval_id], map_row)
            .optional()?
        else {
            return Ok(Err(ApprovalStoreError::NotFound));
        };
        if matches!(
            record.status,
            ApprovalStatus::Consumed | ApprovalStatus::Denied | ApprovalStatus::Revoked
        ) {
            return Ok(Err(ApprovalStoreError::InvalidTransition));
        }
        tx.execute(
            "UPDATE human_approvals SET status = 'revoked', approver_principal = ?2,
                approver_kind = ?3, approver_channel = ?4, approver_peer_ip = ?5,
                decision_reason = ?6, decided_at = COALESCE(decided_at, ?7)
             WHERE approval_id = ?1",
            params![
                approval_id,
                approver_principal.trim(),
                approver_kind.trim(),
                approver_channel.trim(),
                approver_peer_ip,
                reason,
                now
            ],
        )?;
        let record = tx.query_row(&sql, params![approval_id], map_row)?;
        tx.commit()?;
        Ok(Ok(record))
    }

    /// Atomically consume an approved one-shot approval before tool execution.
    pub fn consume_approved_execution(
        &self,
        approval_id: &str,
        expected_binding_hash: &str,
        expected_requester_principal: &str,
        now: i64,
    ) -> Result<HumanApprovalRecord, ApprovalConsumeError> {
        if !is_valid_approval_id(approval_id) {
            return Err(ApprovalConsumeError::NotFound);
        }
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| ApprovalConsumeError::NotFound)?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        let record = match tx.query_row(&sql, params![approval_id], map_row).optional() {
            Ok(Some(record)) => record,
            Ok(None) => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotFound);
            }
            Err(_) => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotFound);
            }
        };
        match record.status {
            ApprovalStatus::Consumed => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::AlreadyConsumed);
            }
            ApprovalStatus::Approved => {}
            ApprovalStatus::Expired => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::Expired);
            }
            ApprovalStatus::Pending | ApprovalStatus::Denied | ApprovalStatus::Revoked => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotApproved);
            }
        }
        if record.consumed_at.is_some() {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::AlreadyConsumed);
        }
        if record.expires_at <= now {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::Expired);
        }
        if record.requester_principal != expected_requester_principal {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::PrincipalMismatch);
        }
        if record.execution_binding_hash != expected_binding_hash {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::BindingMismatch);
        }
        let changed = match tx.execute(
            "UPDATE human_approvals SET status='consumed', consumed_at=?1
             WHERE approval_id=?2 AND status='approved' AND consumed_at IS NULL
               AND expires_at > ?1 AND execution_binding_hash=?3 AND requester_principal=?4",
            params![
                now,
                approval_id,
                expected_binding_hash,
                expected_requester_principal
            ],
        ) {
            Ok(changed) => changed,
            Err(_) => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotFound);
            }
        };
        if changed != 1 {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::AlreadyConsumed);
        }
        let record = match tx.query_row(&sql, params![approval_id], map_row) {
            Ok(record) => record,
            Err(_) => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotFound);
            }
        };
        if tx.commit().is_err() {
            return Err(ApprovalConsumeError::NotFound);
        }
        Ok(record)
    }

    pub fn record_approval_execution_outcome(
        &self,
        approval_id: &str,
        outcome: &str,
    ) -> anyhow::Result<Result<HumanApprovalRecord, ApprovalConsumeError>> {
        if !matches!(
            outcome,
            "completed" | "failed" | "outcome_unknown" | "cancelled"
        ) {
            return Ok(Err(ApprovalConsumeError::OutcomeMutationRejected));
        }
        let conn = self.lock_connection(StoreDomain::Core);
        let changed = conn.execute(
            "UPDATE human_approvals SET execution_outcome = ?2
             WHERE approval_id = ?1 AND status = 'consumed' AND execution_outcome IS NULL",
            params![approval_id, outcome],
        )?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        let record = conn
            .query_row(&sql, params![approval_id], map_row)
            .optional()?;
        match record {
            Some(record)
                if changed == 1 || record.execution_outcome.as_deref() == Some(outcome) =>
            {
                Ok(Ok(record))
            }
            Some(_) => Ok(Err(ApprovalConsumeError::NotApproved)),
            None => Ok(Err(ApprovalConsumeError::NotFound)),
        }
    }

    /// Bounded retention: never removes active unexpired approved rows.
    pub fn purge_stale_approvals(&self, now: i64) -> anyhow::Result<usize> {
        let cutoff = now.saturating_sub(APPROVAL_RETENTION_SECS);
        let conn = self.lock_connection(StoreDomain::Core);
        let deleted = conn.execute(
            "DELETE FROM human_approvals
             WHERE status IN ('expired', 'consumed', 'denied', 'revoked')
               AND COALESCE(consumed_at, decided_at, expires_at, created_at) <= ?1
               AND NOT (status = 'approved' AND consumed_at IS NULL AND expires_at > ?2)",
            params![cutoff, now],
        )?;
        Ok(deleted)
    }

    pub fn purge_stale_approvals_batch(&self, now: i64, limit: i64) -> anyhow::Result<usize> {
        let cutoff = now.saturating_sub(APPROVAL_RETENTION_SECS);
        let limit = limit.max(1);
        let conn = self.lock_connection(StoreDomain::Core);
        let deleted = conn.execute(
            "DELETE FROM human_approvals WHERE rowid IN (
                SELECT rowid FROM human_approvals
                WHERE status IN ('expired', 'consumed', 'denied', 'revoked')
                  AND COALESCE(consumed_at, decided_at, expires_at, created_at) <= ?1
                LIMIT ?2)",
            params![cutoff, limit],
        )?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_pending() -> NewPendingApproval {
        NewPendingApproval {
            requester_principal: "agent:worker".into(),
            project: Some("demo".into()),
            tool_name: "write_project_file".into(),
            risk_class: HighRiskClass::ProtectedPathWrite,
            action_summary: "write file with token wc_pat_1234567890".into(),
            execution_binding_hash: "hash-1".into(),
            policy_epoch: 1,
            workflow_session_id: None,
            ttl_secs: Some(600),
        }
    }

    #[test]
    fn approval_lifecycle_is_one_shot_and_redacts_summary() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("state.db")).unwrap();
        let pending = db
            .create_or_reuse_pending_approval(&new_pending(), 100)
            .unwrap();
        assert!(!pending.action_summary.contains("wc_pat_1234567890"));
        assert!(pending.action_summary.len() <= MAX_ACTION_SUMMARY_BYTES);
        let reused = db
            .create_or_reuse_pending_approval(&new_pending(), 101)
            .unwrap();
        assert_eq!(reused.approval_id, pending.approval_id);
        let approved = db
            .decide_approval(
                &pending.approval_id,
                true,
                "local_operator:1",
                "local_operator_session",
                "desktop_local",
                Some("127.0.0.1"),
                None,
                102,
            )
            .unwrap()
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);
        assert!(db
            .consume_approved_execution(&pending.approval_id, "hash-x", "agent:worker", 103)
            .is_err());
        assert!(db
            .consume_approved_execution(&pending.approval_id, "hash-1", "agent:other", 103)
            .is_err());
        let consumed = db
            .consume_approved_execution(&pending.approval_id, "hash-1", "agent:worker", 103)
            .unwrap();
        assert_eq!(consumed.status, ApprovalStatus::Consumed);
        assert_eq!(
            db.consume_approved_execution(&pending.approval_id, "hash-1", "agent:worker", 104)
                .unwrap_err(),
            ApprovalConsumeError::AlreadyConsumed
        );
    }

    #[test]
    fn expired_and_active_approval_retention() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("state.db")).unwrap();
        let pending = db
            .create_or_reuse_pending_approval(&new_pending(), 100)
            .unwrap();
        let denied = db
            .decide_approval(
                &pending.approval_id,
                false,
                "op",
                "local_operator_session",
                "cli_local",
                None,
                None,
                110,
            )
            .unwrap()
            .unwrap();
        assert_eq!(denied.status, ApprovalStatus::Denied);
        assert!(db.purge_stale_approvals(111).unwrap() == 0);
        assert_eq!(
            db.purge_stale_approvals(110 + APPROVAL_RETENTION_SECS + 1)
                .unwrap(),
            1
        );
    }
}
