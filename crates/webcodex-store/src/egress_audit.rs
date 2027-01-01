//! Secret-free durable audit ledger for outbound data egress decisions.

use crate::{is_valid_project_identifier, Database, StoreDomain};
use anyhow::{ensure, Context};
use rusqlite::{params, Row};
use webcodex_core::security_plane::{DataClassification, EgressAuditAction, EgressAuditRecord};
use webcodex_core::sensitive_text::scan_sensitive_content;

pub const MAX_EGRESS_AUDIT_LIST_LIMIT: usize = 1_000;
pub const MAX_EGRESS_AUDIT_RULE_IDS: usize = 64;
pub const EGRESS_AUDIT_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
pub const MAX_RETAINED_EGRESS_AUDIT_ROWS: usize = 100_000;

fn classification_as_str(value: DataClassification) -> &'static str {
    match value {
        DataClassification::Public => "public",
        DataClassification::Internal => "internal",
        DataClassification::Confidential => "confidential",
        DataClassification::RestrictedSecret => "restricted_secret",
    }
}

fn parse_classification(value: &str) -> anyhow::Result<DataClassification> {
    match value {
        "public" => Ok(DataClassification::Public),
        "internal" => Ok(DataClassification::Internal),
        "confidential" => Ok(DataClassification::Confidential),
        "restricted_secret" => Ok(DataClassification::RestrictedSecret),
        other => anyhow::bail!("unknown data classification: {other}"),
    }
}

fn action_as_str(value: EgressAuditAction) -> &'static str {
    match value {
        EgressAuditAction::Allowed => "allowed",
        EgressAuditAction::Redacted => "redacted",
        EgressAuditAction::Blocked => "blocked",
    }
}

fn parse_action(value: &str) -> anyhow::Result<EgressAuditAction> {
    match value {
        "allowed" => Ok(EgressAuditAction::Allowed),
        "redacted" => Ok(EgressAuditAction::Redacted),
        "blocked" => Ok(EgressAuditAction::Blocked),
        other => anyhow::bail!("unknown egress audit action: {other}"),
    }
}

fn map_row(row: &Row<'_>) -> rusqlite::Result<EgressAuditRecord> {
    let classification_raw: String = row.get(5)?;
    let rule_ids_raw: String = row.get(9)?;
    let action_raw: String = row.get(10)?;
    let classification = parse_classification(&classification_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        )
    })?;
    let rule_ids: Vec<String> = serde_json::from_str(&rule_ids_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let action_taken = parse_action(&action_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        )
    })?;
    let bytes_scanned: i64 = row.get(6)?;
    let bytes_emitted: i64 = row.get(7)?;
    let secrets_detected_count: i64 = row.get(8)?;
    Ok(EgressAuditRecord {
        event_id: row.get(0)?,
        project: row.get(1)?,
        tool_name: row.get(2)?,
        transport: row.get(3)?,
        target_provider: row.get(4)?,
        classification,
        bytes_scanned: bytes_scanned.max(0) as usize,
        bytes_emitted: bytes_emitted.max(0) as usize,
        secrets_detected_count: secrets_detected_count.max(0) as usize,
        rule_ids,
        action_taken,
        created_at: row.get(11)?,
    })
}

fn ensure_metadata_free_of_secrets(field: &str, value: &str) -> anyhow::Result<()> {
    ensure!(
        scan_sensitive_content(value).is_empty(),
        "egress audit field {field} must never contain secret material"
    );
    Ok(())
}

impl Database {
    pub fn record_data_egress_audit(&self, record: &EgressAuditRecord) -> anyhow::Result<()> {
        ensure!(!record.event_id.trim().is_empty(), "event_id required");
        ensure!(record.event_id.len() <= 128, "event_id too long");
        ensure!(
            !record.tool_name.trim().is_empty() && record.tool_name.len() <= 128,
            "invalid tool_name"
        );
        ensure!(
            !record.transport.trim().is_empty() && record.transport.len() <= 64,
            "invalid transport"
        );
        ensure!(
            !record.target_provider.trim().is_empty() && record.target_provider.len() <= 128,
            "invalid target_provider"
        );
        ensure!(
            record.rule_ids.len() <= MAX_EGRESS_AUDIT_RULE_IDS,
            "too many rule ids"
        );
        for rule in &record.rule_ids {
            ensure!(
                !rule.trim().is_empty()
                    && rule.len() <= 64
                    && rule.bytes().all(|byte| byte.is_ascii_alphanumeric()
                        || matches!(byte, b'_' | b'-' | b':' | b'.')),
                "invalid rule id"
            );
        }
        if let Some(project) = record.project.as_deref() {
            ensure!(
                is_valid_project_identifier(project),
                "project must be 1..=256 printable non-control bytes"
            );
        }
        ensure_metadata_free_of_secrets("project", record.project.as_deref().unwrap_or(""))?;
        ensure_metadata_free_of_secrets("tool_name", &record.tool_name)?;
        ensure_metadata_free_of_secrets("transport", &record.transport)?;
        ensure_metadata_free_of_secrets("target_provider", &record.target_provider)?;
        let rule_ids_json = serde_json::to_string(&record.rule_ids)?;
        ensure!(rule_ids_json.len() <= 8_192, "rule_ids_json too large");
        let conn = self.lock_connection(StoreDomain::Core);
        conn.execute(
            "INSERT OR REPLACE INTO data_egress_audit (event_id, project, tool_name, transport,
                target_provider, classification, bytes_scanned, bytes_emitted,
                secrets_detected_count, rule_ids_json, action_taken, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                record.event_id,
                record.project,
                record.tool_name,
                record.transport,
                record.target_provider,
                classification_as_str(record.classification),
                record.bytes_scanned as i64,
                record.bytes_emitted as i64,
                record.secrets_detected_count as i64,
                rule_ids_json,
                action_as_str(record.action_taken),
                record.created_at
            ],
        )
        .context("record data egress audit")?;
        Ok(())
    }

    pub fn list_data_egress_audit(
        &self,
        project: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<EgressAuditRecord>> {
        let limit = limit.clamp(1, MAX_EGRESS_AUDIT_LIST_LIMIT) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let project = project.map(str::trim).filter(|value| !value.is_empty());
        if let Some(project) = project {
            ensure!(
                is_valid_project_identifier(project),
                "project must be 1..=256 printable non-control bytes"
            );
        }
        let mut out = Vec::new();
        if let Some(project) = project {
            let mut stmt = conn.prepare(
                "SELECT event_id, project, tool_name, transport, target_provider, classification,
                    bytes_scanned, bytes_emitted, secrets_detected_count, rule_ids_json,
                    action_taken, created_at
                 FROM data_egress_audit WHERE project = ?1
                 ORDER BY created_at DESC, event_id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![project, limit], map_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT event_id, project, tool_name, transport, target_provider, classification,
                    bytes_scanned, bytes_emitted, secrets_detected_count, rule_ids_json,
                    action_taken, created_at
                 FROM data_egress_audit
                 ORDER BY created_at DESC, event_id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit], map_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn purge_stale_egress_audit(&self, now: i64, row_cap: usize) -> anyhow::Result<usize> {
        let cutoff = now.saturating_sub(EGRESS_AUDIT_RETENTION_SECS);
        let cap = row_cap.clamp(1, MAX_RETAINED_EGRESS_AUDIT_ROWS) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let mut deleted = conn.execute(
            "DELETE FROM data_egress_audit WHERE created_at <= ?1",
            params![cutoff],
        )?;
        deleted += conn.execute(
            "DELETE FROM data_egress_audit WHERE rowid IN (
                SELECT rowid FROM data_egress_audit
                ORDER BY created_at DESC, rowid DESC
                LIMIT -1 OFFSET ?1)",
            params![cap],
        )?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_secret_in_metadata_and_enforces_retention() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("state.db")).unwrap();
        let mut record = EgressAuditRecord {
            event_id: "wc_egress_1".into(),
            project: Some("demo".into()),
            tool_name: "read_file".into(),
            transport: "mcp".into(),
            target_provider: "local".into(),
            classification: DataClassification::Confidential,
            bytes_scanned: 10,
            bytes_emitted: 10,
            secrets_detected_count: 0,
            rule_ids: vec!["aws_access_key".into()],
            action_taken: EgressAuditAction::Allowed,
            created_at: 100,
        };
        db.record_data_egress_audit(&record).unwrap();
        record.event_id = "wc_egress_2".into();
        record.tool_name = "AKIAIOSFODNN7EXAMPLE".into();
        assert!(db.record_data_egress_audit(&record).is_err());
        let listed = db.list_data_egress_audit(Some("demo"), 10).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].rule_ids, vec!["aws_access_key".to_string()]);
        assert_eq!(
            db.purge_stale_egress_audit(100 + EGRESS_AUDIT_RETENTION_SECS + 1, 1)
                .unwrap(),
            1
        );
    }
}
