//! Per-project security policy persistence with a monotonic policy epoch.

use crate::{is_valid_project_identifier, Database, StoreDomain};
use anyhow::{ensure, Context};
use rusqlite::{params, OptionalExtension};
use webcodex_core::security_plane::ProjectSecurityPolicy;

impl Database {
    pub fn get_project_security_policy(
        &self,
        project: &str,
    ) -> anyhow::Result<Option<ProjectSecurityPolicy>> {
        let project = project.trim();
        ensure!(
            is_valid_project_identifier(project),
            "project must be 1..=256 printable non-control bytes"
        );
        let conn = self.lock_connection(StoreDomain::Core);
        let row = conn
            .query_row(
                "SELECT policy_json, policy_epoch FROM project_security_policies WHERE project = ?1",
                params![project],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        let Some((json, epoch)) = row else {
            return Ok(None);
        };
        let mut policy: ProjectSecurityPolicy =
            serde_json::from_str(&json).context("parse persisted project security policy")?;
        policy.policy_epoch = epoch.max(0) as u64;
        Ok(Some(policy))
    }

    /// Atomically replace the policy and increment `policy_epoch` starting at 1.
    pub fn upsert_project_security_policy(
        &self,
        project: &str,
        policy: &ProjectSecurityPolicy,
        updated_by: &str,
        now: i64,
    ) -> anyhow::Result<ProjectSecurityPolicy> {
        let project = project.trim();
        ensure!(
            is_valid_project_identifier(project),
            "project must be 1..=256 printable non-control bytes"
        );
        ensure!(
            !updated_by.trim().is_empty(),
            "updated_by must not be empty"
        );
        ensure!(now > 0, "now must be positive");
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let previous: i64 = tx
            .query_row(
                "SELECT policy_epoch FROM project_security_policies WHERE project = ?1",
                params![project],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let next_epoch = previous
            .max(0)
            .checked_add(1)
            .context("policy epoch overflow")?;
        let mut next = policy.clone();
        next.policy_epoch = next_epoch as u64;
        let json = serde_json::to_string(&next)?;
        tx.execute(
            "INSERT INTO project_security_policies (project, policy_json, policy_epoch, updated_at, updated_by)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(project) DO UPDATE SET
                 policy_json = excluded.policy_json,
                 policy_epoch = excluded.policy_epoch,
                 updated_at = excluded.updated_at,
                 updated_by = excluded.updated_by",
            params![project, json, next_epoch, now, updated_by.trim()],
        )?;
        tx.commit()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webcodex_core::security_plane::SandboxMode;

    #[test]
    fn upsert_increments_epoch_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let db = Database::open(&path).unwrap();
        assert!(db.get_project_security_policy("demo").unwrap().is_none());
        let mut policy = ProjectSecurityPolicy::default();
        policy.sandbox_override = Some(SandboxMode::RestrictedToken);
        let first = db
            .upsert_project_security_policy("demo", &policy, "op", 100)
            .unwrap();
        assert_eq!(first.policy_epoch, 1);
        let second = db
            .upsert_project_security_policy("demo", &first, "op", 101)
            .unwrap();
        assert_eq!(second.policy_epoch, 2);
        let loaded = db.get_project_security_policy("demo").unwrap().unwrap();
        assert_eq!(loaded.policy_epoch, 2);
        assert_eq!(loaded.sandbox_override, Some(SandboxMode::RestrictedToken));
    }
}
