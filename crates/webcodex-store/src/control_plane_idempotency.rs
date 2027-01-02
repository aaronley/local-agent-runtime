//! Keyed idempotency for Phase 3 control-plane mutations.
//!
//! Mirrors `wc_goal_idempotency`: caller-scoped keys are trimmed to
//! 1..=128 UTF-8 bytes, hashed with the canonical `digest_text`/`digest_json`
//! domain separation, and checked plus inserted inside the caller's
//! `BEGIN IMMEDIATE` transaction so replay/conflict classification is atomic
//! with the mutation.

use crate::{Database, StoreDomain};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Passing this domain to `digest_text`/`digest_json` yields the effective
/// byte prefix `wc-cp-idemp-v1\0` (the helpers append one NUL separator).
pub const CONTROL_PLANE_IDEMPOTENCY_DOMAIN: &str = "wc-cp-idemp-v1";
pub const MAX_CONTROL_PLANE_IDEMPOTENCY_KEY_BYTES: usize = 128;
pub const MAX_CONTROL_PLANE_IDEMPOTENCY_RESPONSE_CHARS: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneIdempotencyRecord {
    pub principal_digest: String,
    pub operation: String,
    pub key_hash: String,
    pub request_hash: String,
    pub resource_id: String,
    pub response_json: String,
    pub created_at_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneIdempotencyOutcome {
    pub replayed: bool,
    pub state_changed: bool,
    pub resource_id: String,
    pub response_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneIdempotentResponse {
    pub resource_id: String,
    pub response_json: String,
}

pub fn validate_control_plane_idempotency_key(key: &str) -> anyhow::Result<String> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CONTROL_PLANE_IDEMPOTENCY_KEY_BYTES
        || trimmed.contains('\0')
    {
        anyhow::bail!(
            "invalid_idempotency_key: key must be trimmed 1..={MAX_CONTROL_PLANE_IDEMPOTENCY_KEY_BYTES} UTF-8 bytes"
        );
    }
    Ok(trimmed.to_string())
}

pub fn control_plane_idempotency_key_hash(key: &str) -> anyhow::Result<String> {
    let trimmed = validate_control_plane_idempotency_key(key)?;
    Ok(crate::store_primitives::digest_text(
        CONTROL_PLANE_IDEMPOTENCY_DOMAIN,
        &trimmed,
    ))
}

pub fn control_plane_request_hash(request: &Value) -> anyhow::Result<String> {
    crate::store_primitives::digest_json(CONTROL_PLANE_IDEMPOTENCY_DOMAIN, request)
        .map_err(|error| anyhow::anyhow!("invalid_control_plane_idempotency_request: {error}"))
}

fn validate_scope(principal_digest: &str, operation: &str) -> anyhow::Result<()> {
    if principal_digest.trim().is_empty() || principal_digest.len() > 256 {
        anyhow::bail!("invalid_idempotency_principal_digest");
    }
    if operation.trim().is_empty()
        || operation.len() > 128
        || operation.bytes().any(|b| b.is_ascii_control())
    {
        anyhow::bail!("invalid_idempotency_operation");
    }
    Ok(())
}

pub(super) fn lookup_control_plane_idempotency_in_tx(
    transaction: &Transaction<'_>,
    principal_digest: &str,
    operation: &str,
    key_hash: &str,
    request_hash: &str,
) -> anyhow::Result<Option<ControlPlaneIdempotencyOutcome>> {
    let existing: Option<(String, String, String)> = transaction
        .query_row(
            "SELECT request_hash, resource_id, response_json
             FROM wc_control_plane_idempotency
             WHERE principal_digest = ?1 AND operation = ?2 AND key_hash = ?3",
            params![principal_digest, operation, key_hash],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    match existing {
        None => Ok(None),
        Some((stored_request_hash, resource_id, response_json))
            if stored_request_hash == request_hash =>
        {
            Ok(Some(ControlPlaneIdempotencyOutcome {
                replayed: true,
                state_changed: false,
                resource_id,
                response_json,
            }))
        }
        Some(_) => anyhow::bail!(
            "idempotency_key_conflict: idempotency key was already used with a different request"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_control_plane_idempotency_in_tx(
    transaction: &Transaction<'_>,
    principal_digest: &str,
    operation: &str,
    key_hash: &str,
    request_hash: &str,
    resource_id: &str,
    response_json: &str,
    now: i64,
) -> anyhow::Result<()> {
    if resource_id.trim().is_empty() {
        anyhow::bail!("invalid_idempotency_resource_id");
    }
    if response_json.is_empty()
        || response_json.chars().count() > MAX_CONTROL_PLANE_IDEMPOTENCY_RESPONSE_CHARS
    {
        anyhow::bail!("invalid_idempotency_response_json");
    }
    transaction.execute(
        "INSERT INTO wc_control_plane_idempotency (
            principal_digest, operation, key_hash, request_hash,
            resource_id, response_json, created_at_unix_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            principal_digest,
            operation,
            key_hash,
            request_hash,
            resource_id,
            response_json,
            now,
        ],
    )?;
    Ok(())
}

impl Database {
    /// Executes a mutating control-plane operation atomically with keyed
    /// idempotency. An exact replay returns the stored response without
    /// running `execute`; a same-key/different-request call fails closed with
    /// `idempotency_key_conflict`.
    pub fn run_control_plane_idempotent_operation<F>(
        &self,
        principal_digest: &str,
        operation: &str,
        idempotency_key: &str,
        request: &Value,
        now: i64,
        execute: F,
    ) -> anyhow::Result<ControlPlaneIdempotencyOutcome>
    where
        F: FnOnce(&Transaction<'_>) -> anyhow::Result<ControlPlaneIdempotentResponse>,
    {
        validate_scope(principal_digest, operation)?;
        let key_hash = control_plane_idempotency_key_hash(idempotency_key)?;
        let request_hash = control_plane_request_hash(request)?;
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(outcome) = lookup_control_plane_idempotency_in_tx(
            &transaction,
            principal_digest,
            operation,
            &key_hash,
            &request_hash,
        )? {
            transaction.commit()?;
            return Ok(outcome);
        }
        let response = execute(&transaction)?;
        record_control_plane_idempotency_in_tx(
            &transaction,
            principal_digest,
            operation,
            &key_hash,
            &request_hash,
            &response.resource_id,
            &response.response_json,
            now,
        )?;
        transaction.commit()?;
        Ok(ControlPlaneIdempotencyOutcome {
            replayed: false,
            state_changed: true,
            resource_id: response.resource_id,
            response_json: response.response_json,
        })
    }

    /// Bounded retention sweep for stored idempotency responses. Deletes at
    /// most 500 expired rows per call.
    pub fn prune_expired_control_plane_idempotency(
        &self,
        cutoff_unix_ms: i64,
        limit: usize,
    ) -> anyhow::Result<usize> {
        let limit = limit.min(500) as i64;
        if limit == 0 {
            return Ok(0);
        }
        let conn = self.lock_connection(StoreDomain::Core);
        let deleted = conn.execute(
            "DELETE FROM wc_control_plane_idempotency
             WHERE rowid IN (
                 SELECT rowid FROM wc_control_plane_idempotency
                 WHERE created_at_unix_ms <= ?1
                 ORDER BY created_at_unix_ms ASC, rowid ASC
                 LIMIT ?2
             )",
            params![cutoff_unix_ms, limit],
        )?;
        Ok(deleted)
    }

    pub fn lookup_control_plane_idempotency_record(
        &self,
        principal_digest: &str,
        operation: &str,
        idempotency_key: &str,
    ) -> anyhow::Result<Option<ControlPlaneIdempotencyRecord>> {
        validate_scope(principal_digest, operation)?;
        let key_hash = control_plane_idempotency_key_hash(idempotency_key)?;
        let conn = self.lock_connection(StoreDomain::Core);
        let record = conn
            .query_row(
                "SELECT principal_digest, operation, key_hash, request_hash,
                        resource_id, response_json, created_at_unix_ms
                 FROM wc_control_plane_idempotency
                 WHERE principal_digest = ?1 AND operation = ?2 AND key_hash = ?3",
                params![principal_digest, operation, key_hash],
                |row| {
                    Ok(ControlPlaneIdempotencyRecord {
                        principal_digest: row.get(0)?,
                        operation: row.get(1)?,
                        key_hash: row.get(2)?,
                        request_hash: row.get(3)?,
                        resource_id: row.get(4)?,
                        response_json: row.get(5)?,
                        created_at_unix_ms: row.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn control_plane_idempotency_replays_exact_and_conflicts_on_different_request() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("idempotency.db")).unwrap();
        let principal = "wc_commprincipal_test";
        let request = json!({"task_id": "t1", "action": "submit"});
        let mut executions = 0usize;
        for index in 0..510 {
            db.conn_for_tests()
                .execute(
                    "INSERT INTO wc_control_plane_idempotency (
                        principal_digest, operation, key_hash, request_hash,
                        resource_id, response_json, created_at_unix_ms
                     ) VALUES (?1, 'prune', ?2, 'req', 'res', '{}', ?3)",
                    params![principal, format!("key-{index:04}"), index],
                )
                .unwrap();
        }
        assert_eq!(
            db.prune_expired_control_plane_idempotency(10_000, 1000)
                .unwrap(),
            500
        );
        assert_eq!(
            db.prune_expired_control_plane_idempotency(10_000, 1000)
                .unwrap(),
            10
        );
        assert_eq!(
            db.prune_expired_control_plane_idempotency(10_000, 1000)
                .unwrap(),
            0
        );
        db.conn_for_tests()
            .execute("DELETE FROM wc_control_plane_idempotency", [])
            .unwrap();
        let first = db
            .run_control_plane_idempotent_operation(
                principal,
                "submit_control_plan",
                "  key-1  ",
                &request,
                100,
                |_tx| {
                    executions += 1;
                    Ok(ControlPlaneIdempotentResponse {
                        resource_id: "plan-1".into(),
                        response_json: r#"{"plan_id":"plan-1"}"#.into(),
                    })
                },
            )
            .unwrap();
        assert!(!first.replayed);
        assert!(first.state_changed);
        assert_eq!(first.resource_id, "plan-1");
        assert_eq!(executions, 1);

        let replay = db
            .run_control_plane_idempotent_operation(
                principal,
                "submit_control_plan",
                "key-1",
                &request,
                101,
                |_tx| {
                    executions += 1;
                    Ok(ControlPlaneIdempotentResponse {
                        resource_id: "plan-other".into(),
                        response_json: "{}".into(),
                    })
                },
            )
            .unwrap();
        assert!(replay.replayed);
        assert!(!replay.state_changed);
        assert_eq!(replay.resource_id, "plan-1");
        assert_eq!(replay.response_json, r#"{"plan_id":"plan-1"}"#);
        assert_eq!(executions, 1);

        let conflict = db
            .run_control_plane_idempotent_operation(
                principal,
                "submit_control_plan",
                "key-1",
                &json!({"task_id": "t2", "action": "submit"}),
                102,
                |_tx| {
                    executions += 1;
                    Ok(ControlPlaneIdempotentResponse {
                        resource_id: "never".into(),
                        response_json: "{}".into(),
                    })
                },
            )
            .unwrap_err()
            .to_string();
        assert!(conflict.contains("idempotency_key_conflict"), "{conflict}");
        assert_eq!(executions, 1);

        let stored = db
            .lookup_control_plane_idempotency_record(principal, "submit_control_plan", "key-1")
            .unwrap()
            .unwrap();
        assert_eq!(stored.resource_id, "plan-1");
        assert_eq!(
            stored.request_hash,
            control_plane_request_hash(&request).unwrap()
        );

        // Different principal does not observe the first principal's key.
        let other = db
            .run_control_plane_idempotent_operation(
                "wc_commprincipal_other",
                "submit_control_plan",
                "key-1",
                &request,
                103,
                |_tx| {
                    Ok(ControlPlaneIdempotentResponse {
                        resource_id: "plan-2".into(),
                        response_json: r#"{"plan_id":"plan-2"}"#.into(),
                    })
                },
            )
            .unwrap();
        assert!(!other.replayed);
        assert_eq!(other.resource_id, "plan-2");
    }

    #[test]
    fn control_plane_idempotency_key_bounds_and_hash_domain() {
        assert!(validate_control_plane_idempotency_key("   ").is_err());
        assert!(validate_control_plane_idempotency_key(&"a".repeat(129)).is_err());
        assert!(validate_control_plane_idempotency_key(&"a".repeat(128)).is_ok());
        let expected = crate::store_primitives::digest_text("wc-cp-idemp-v1", "key");
        assert_eq!(
            control_plane_idempotency_key_hash(" key ").unwrap(),
            expected
        );
        let err = crate::store_primitives::digest_json("wc-cp-idemp-v1", &json!({"a":1})).unwrap();
        assert_eq!(control_plane_request_hash(&json!({"a":1})).unwrap(), err);
    }

    #[test]
    fn control_plane_idempotency_rolls_back_when_mutation_fails() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("idempotency-rollback.db")).unwrap();
        let failed = db.run_control_plane_idempotent_operation(
            "principal",
            "op",
            "key",
            &json!({"a": 1}),
            100,
            |_tx| anyhow::bail!("mutation_failed"),
        );
        assert!(failed.is_err());
        assert!(db
            .lookup_control_plane_idempotency_record("principal", "op", "key")
            .unwrap()
            .is_none());
    }
}
