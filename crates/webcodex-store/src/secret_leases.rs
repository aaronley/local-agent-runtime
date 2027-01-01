//! Metadata-only secret lease ledger. Plaintext secret material never enters SQLite.

use crate::{is_valid_project_identifier, Database, StoreDomain};
use anyhow::{ensure, Context};
use rusqlite::{params, OptionalExtension, Row};
use webcodex_core::security_plane::{
    compute_secret_lease_binding_digest, is_valid_lease_id, is_valid_secret_ref, SecretLeaseRecord,
    SecretLeaseStatus, SecretLeaseTargetKind,
};

pub const DEFAULT_SECRET_LEASE_TTL_SECS: i64 = 900;
pub const MAX_SECRET_LEASE_TTL_SECS: i64 = 86_400;
pub const MAX_SECRET_LEASE_LIST_LIMIT: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSecretLease {
    pub secret_ref: String,
    pub target_kind: SecretLeaseTargetKind,
    pub target_id: String,
    pub project: Option<String>,
    pub issued_by: String,
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretLeaseError {
    InvalidSecretRef,
    InvalidTarget,
    InvalidIssuedBy,
    InvalidProject,
    InvalidTtl,
    LeaseNotFound(String),
    LeaseBindingMismatch,
    LeaseRevoked,
    LeaseExpired,
}

impl SecretLeaseError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidSecretRef => "invalid_secret_ref",
            Self::InvalidTarget => "invalid_lease_target",
            Self::InvalidIssuedBy => "invalid_lease_issuer",
            Self::InvalidProject => "invalid_lease_project",
            Self::InvalidTtl => "invalid_lease_ttl",
            Self::LeaseNotFound(_) => "secret_lease_not_found",
            Self::LeaseBindingMismatch => "lease_binding_mismatch",
            Self::LeaseRevoked => "secret_lease_revoked",
            Self::LeaseExpired => "secret_lease_expired",
        }
    }
}

impl std::fmt::Display for SecretLeaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for SecretLeaseError {}

fn lease_target_kind_from_str(value: &str) -> anyhow::Result<SecretLeaseTargetKind> {
    match value {
        "mcp_provider" => Ok(SecretLeaseTargetKind::McpProvider),
        "acp_agent" => Ok(SecretLeaseTargetKind::AcpAgent),
        "native_plugin" => Ok(SecretLeaseTargetKind::NativePlugin),
        "task" => Ok(SecretLeaseTargetKind::Task),
        other => anyhow::bail!("unknown secret lease target kind: {other}"),
    }
}

fn map_row(row: &Row<'_>) -> rusqlite::Result<SecretLeaseRecord> {
    let target_kind_raw: String = row.get(2)?;
    let target_kind = lease_target_kind_from_str(&target_kind_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        )
    })?;
    Ok(SecretLeaseRecord {
        lease_id: row.get(0)?,
        secret_ref: row.get(1)?,
        target_kind,
        target_id: row.get(3)?,
        project: row.get(4)?,
        issued_by: row.get(5)?,
        binding_digest: row.get(6)?,
        created_at: row.get(7)?,
        expires_at: row.get(8)?,
        revoked_at: row.get(9)?,
        revocation_reason: row.get(10)?,
        revocation_acked_at: row.get(11)?,
        last_used_at: row.get(12)?,
    })
}

const SELECT_COLUMNS: &str = "lease_id, secret_ref, target_kind, target_id, project, issued_by, \
    binding_digest, created_at, expires_at, revoked_at, revocation_reason, revocation_acked_at, last_used_at";

impl Database {
    pub fn create_secret_lease(
        &self,
        input: &NewSecretLease,
        now: i64,
    ) -> anyhow::Result<Result<SecretLeaseRecord, SecretLeaseError>> {
        if !is_valid_secret_ref(&input.secret_ref) {
            return Ok(Err(SecretLeaseError::InvalidSecretRef));
        }
        let target_id = input.target_id.trim();
        if target_id.is_empty() || target_id.len() > 256 || target_id.chars().any(char::is_control)
        {
            return Ok(Err(SecretLeaseError::InvalidTarget));
        }
        let issued_by = input.issued_by.trim();
        if issued_by.is_empty() || issued_by.len() > 256 || issued_by.chars().any(char::is_control)
        {
            return Ok(Err(SecretLeaseError::InvalidIssuedBy));
        }
        let ttl = input.ttl_secs.unwrap_or(DEFAULT_SECRET_LEASE_TTL_SECS);
        if !(1..=MAX_SECRET_LEASE_TTL_SECS).contains(&ttl) {
            return Ok(Err(SecretLeaseError::InvalidTtl));
        }
        let project = input
            .project
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Some(project) = project {
            if !is_valid_project_identifier(project) {
                return Ok(Err(SecretLeaseError::InvalidProject));
            }
        }
        let lease_id = format!("wc_lease_{}", uuid::Uuid::new_v4().simple());
        debug_assert!(is_valid_lease_id(&lease_id));
        let binding_digest = compute_secret_lease_binding_digest(
            &input.secret_ref,
            input.target_kind,
            target_id,
            project,
        );
        let expires_at = now
            .checked_add(ttl)
            .context("secret lease expiry overflow")?;
        let conn = self.lock_connection(StoreDomain::Core);
        conn.execute(
            "INSERT INTO secret_leases (lease_id, secret_ref, target_kind, target_id, project,
                issued_by, binding_digest, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                lease_id,
                input.secret_ref,
                input.target_kind.as_str(),
                target_id,
                project,
                issued_by,
                binding_digest,
                now,
                expires_at
            ],
        )?;
        let record = SecretLeaseRecord {
            lease_id,
            secret_ref: input.secret_ref.clone(),
            target_kind: input.target_kind,
            target_id: target_id.to_string(),
            project: project.map(str::to_string),
            issued_by: issued_by.to_string(),
            binding_digest,
            created_at: now,
            expires_at,
            revoked_at: None,
            revocation_reason: None,
            revocation_acked_at: None,
            last_used_at: None,
        };
        Ok(Ok(record))
    }

    pub fn get_secret_lease(&self, lease_id: &str) -> anyhow::Result<Option<SecretLeaseRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!("SELECT {SELECT_COLUMNS} FROM secret_leases WHERE lease_id = ?1");
        Ok(conn
            .query_row(&sql, params![lease_id], map_row)
            .optional()?)
    }

    pub fn list_secret_leases(
        &self,
        project: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<SecretLeaseRecord>> {
        let limit = limit.clamp(1, MAX_SECRET_LEASE_LIST_LIMIT) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut out = Vec::new();
        if let Some(project) = project.map(str::trim).filter(|value| !value.is_empty()) {
            ensure!(
                is_valid_project_identifier(project),
                "project must be 1..=256 printable non-control bytes"
            );
            let sql = format!(
                "SELECT {SELECT_COLUMNS} FROM secret_leases WHERE project = ?1 ORDER BY created_at DESC, lease_id DESC LIMIT ?2"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![project, limit], map_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let sql = format!(
                "SELECT {SELECT_COLUMNS} FROM secret_leases ORDER BY created_at DESC, lease_id DESC LIMIT ?1"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![limit], map_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn revoke_secret_lease(
        &self,
        lease_id: &str,
        reason: &str,
        now: i64,
    ) -> anyhow::Result<Option<SecretLeaseRecord>> {
        let reason: String = reason
            .chars()
            .filter(|ch| !ch.is_control())
            .take(256)
            .collect();
        let conn = self.lock_connection(StoreDomain::Core);
        let changed = conn.execute(
            "UPDATE secret_leases
             SET revoked_at = COALESCE(revoked_at, ?2),
                 revocation_reason = CASE WHEN revoked_at IS NULL THEN ?3 ELSE revocation_reason END,
                 revocation_acked_at = NULL
             WHERE lease_id = ?1",
            params![lease_id, now, reason],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        drop(conn);
        self.get_secret_lease(lease_id)
    }

    pub fn mark_secret_lease_revocation_acked(
        &self,
        lease_id: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let conn = self.lock_connection(StoreDomain::Core);
        let changed = conn.execute(
            "UPDATE secret_leases SET revocation_acked_at = ?2
             WHERE lease_id = ?1 AND revoked_at IS NOT NULL AND revocation_acked_at IS NULL",
            params![lease_id, now],
        )?;
        Ok(changed == 1)
    }

    pub fn list_pending_secret_lease_revocations(
        &self,
        limit: usize,
    ) -> anyhow::Result<Vec<SecretLeaseRecord>> {
        let limit = limit.clamp(1, MAX_SECRET_LEASE_LIST_LIMIT) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM secret_leases
             WHERE revoked_at IS NOT NULL AND revocation_acked_at IS NULL
             ORDER BY revoked_at ASC, lease_id ASC LIMIT ?1"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![limit], map_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn has_active_secret_lease_for_project(
        &self,
        project: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let project = project.trim();
        ensure!(
            is_valid_project_identifier(project),
            "project must be 1..=256 printable non-control bytes"
        );
        let conn = self.lock_connection(StoreDomain::Core);
        let exists: i64 = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM secret_leases
                WHERE project = ?1 AND revoked_at IS NULL AND expires_at > ?2
            )",
            params![project, now],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }

    pub fn verify_active_secret_lease(
        &self,
        lease_id: &str,
        target_kind: SecretLeaseTargetKind,
        target_id: &str,
        project: Option<&str>,
        now: i64,
    ) -> anyhow::Result<Result<SecretLeaseRecord, SecretLeaseError>> {
        let normalized_project = project.map(str::trim).filter(|value| !value.is_empty());
        if let Some(project) = normalized_project {
            ensure!(
                is_valid_project_identifier(project),
                "project must be 1..=256 printable non-control bytes"
            );
        }
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM secret_leases WHERE lease_id = ?1");
        let Some(record) = tx.query_row(&sql, params![lease_id], map_row).optional()? else {
            return Ok(Err(SecretLeaseError::LeaseNotFound(lease_id.to_string())));
        };
        match record.status_at(now) {
            SecretLeaseStatus::Revoked => return Ok(Err(SecretLeaseError::LeaseRevoked)),
            SecretLeaseStatus::Expired => return Ok(Err(SecretLeaseError::LeaseExpired)),
            SecretLeaseStatus::Active => {}
        }
        let expected = compute_secret_lease_binding_digest(
            &record.secret_ref,
            target_kind,
            target_id,
            normalized_project,
        );
        if record.target_kind != target_kind
            || record.target_id != target_id
            || record.project.as_deref() != normalized_project
            || record.binding_digest != expected
        {
            return Ok(Err(SecretLeaseError::LeaseBindingMismatch));
        }
        tx.execute(
            "UPDATE secret_leases SET last_used_at = ?2
             WHERE lease_id = ?1 AND (last_used_at IS NULL OR last_used_at < ?2)",
            params![lease_id, now],
        )?;
        tx.commit()?;
        Ok(Ok(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_roundtrip_rejects_cross_target_and_revocation_is_immediate() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("state.db")).unwrap();
        let created = db
            .create_secret_lease(
                &NewSecretLease {
                    secret_ref: "provider-main.key".into(),
                    target_kind: SecretLeaseTargetKind::McpProvider,
                    target_id: "provider-a".into(),
                    project: Some("demo".into()),
                    issued_by: "local_operator:abc".into(),
                    ttl_secs: None,
                },
                1000,
            )
            .unwrap()
            .unwrap();
        assert_eq!(created.expires_at, 1900);
        assert!(db
            .verify_active_secret_lease(
                &created.lease_id,
                SecretLeaseTargetKind::McpProvider,
                "provider-b",
                Some("demo"),
                1001,
            )
            .unwrap()
            .is_err());
        assert!(db
            .verify_active_secret_lease(
                &created.lease_id,
                SecretLeaseTargetKind::McpProvider,
                "provider-a",
                Some("demo"),
                1001,
            )
            .unwrap()
            .is_ok());
        db.revoke_secret_lease(&created.lease_id, "operator", 1002)
            .unwrap()
            .unwrap();
        assert_eq!(
            db.verify_active_secret_lease(
                &created.lease_id,
                SecretLeaseTargetKind::McpProvider,
                "provider-a",
                Some("demo"),
                1003,
            )
            .unwrap()
            .unwrap_err(),
            SecretLeaseError::LeaseRevoked
        );
        assert_eq!(
            db.list_pending_secret_lease_revocations(10).unwrap().len(),
            1
        );
        assert!(db
            .mark_secret_lease_revocation_acked(&created.lease_id, 1004)
            .unwrap());
        assert!(db
            .list_pending_secret_lease_revocations(10)
            .unwrap()
            .is_empty());
    }
}
