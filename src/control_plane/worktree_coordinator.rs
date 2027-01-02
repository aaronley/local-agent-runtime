//! Durable managed-worktree lease orchestration.
//!
//! Leases move `provisioning -> active -> verifying_quiesced -> integrating ->
//! released/removed/orphaned` through store-validated transitions. Integration
//! must verify the caller's durable tree snapshot and ignored policy against the
//! verification evidence before entering `integrating`.

use webcodex_core::control_plane::WorktreeLeaseState;
use webcodex_store::{NewTaskWorktreeLease, TaskWorktreeLeaseRecord};

pub fn create_lease(
    db: &webcodex_store::Database,
    input: &NewTaskWorktreeLease,
    now_unix_ms: i64,
) -> anyhow::Result<TaskWorktreeLeaseRecord> {
    db.create_worktree_lease(input, now_unix_ms)
}

pub fn transition(
    db: &webcodex_store::Database,
    lease_id: &str,
    next: WorktreeLeaseState,
    now_unix_ms: i64,
) -> anyhow::Result<TaskWorktreeLeaseRecord> {
    db.transition_worktree_lease(lease_id, next, now_unix_ms)
}

/// Quiesce an active lease before verification snapshots are taken.
pub fn quiesce_for_verification(
    db: &webcodex_store::Database,
    lease_id: &str,
    now_unix_ms: i64,
) -> anyhow::Result<TaskWorktreeLeaseRecord> {
    let lease = db
        .get_worktree_lease(lease_id)?
        .ok_or_else(|| anyhow::anyhow!("worktree_lease_not_found"))?;
    if lease.state == WorktreeLeaseState::VerifyingQuiesced {
        return Ok(lease);
    }
    transition(
        db,
        lease_id,
        WorktreeLeaseState::VerifyingQuiesced,
        now_unix_ms,
    )
}

/// Verify that a `verifying_quiesced` lease owns matching complete evidence
/// before entering `integrating`. The caller supplies the exact expected tree
/// snapshot sha256 and ignored policy.
pub fn open_integration(
    db: &webcodex_store::Database,
    lease_id: &str,
    expected_tree_snapshot_sha256: &str,
    expected_ignored_policy: &str,
    now_unix_ms: i64,
) -> anyhow::Result<TaskWorktreeLeaseRecord> {
    open_integration_checked(
        db,
        lease_id,
        expected_tree_snapshot_sha256,
        expected_ignored_policy,
        None,
        now_unix_ms,
    )
}

/// Checked integration fence additionally binds the exact Runner instance that
/// produced the immutable verification evidence.
pub fn open_integration_checked(
    db: &webcodex_store::Database,
    lease_id: &str,
    expected_tree_snapshot_sha256: &str,
    expected_ignored_policy: &str,
    expected_runner_id: Option<&str>,
    now_unix_ms: i64,
) -> anyhow::Result<TaskWorktreeLeaseRecord> {
    let lease = db
        .get_worktree_lease(lease_id)?
        .ok_or_else(|| anyhow::anyhow!("worktree_lease_not_found"))?;
    if lease.state != WorktreeLeaseState::VerifyingQuiesced {
        anyhow::bail!("worktree_lease_not_verifying_quiesced");
    }
    let evidence = db
        .latest_verification_evidence_for_attempt(&lease.attempt_id)?
        .ok_or_else(|| anyhow::anyhow!("verification_evidence_missing"))?;
    let runner_matches = match expected_runner_id {
        Some(expected) => evidence.runner_id == expected,
        None => !evidence.runner_id.trim().is_empty(),
    };
    if evidence.task_id != lease.task_id
        || evidence.attempt_fence != lease.attempt_fence
        || evidence.lease_id.as_deref() != Some(lease.lease_id.as_str())
        || !runner_matches
        || evidence.ignored_policy.as_str() != expected_ignored_policy
        || evidence.post_tree_snapshot_sha256 != expected_tree_snapshot_sha256
        || evidence.pre_head_sha != evidence.post_head_sha
        || evidence.pre_tree_snapshot_sha256 != evidence.post_tree_snapshot_sha256
        || evidence.live_head_sha.as_deref() != Some(evidence.post_head_sha.as_str())
        || evidence.live_tree_snapshot_sha256.as_deref()
            != Some(evidence.post_tree_snapshot_sha256.as_str())
        || evidence.completeness
            != webcodex_core::control_plane::VerificationSnapshotCompleteness::Complete
        || evidence.verdict != webcodex_core::control_plane::VerificationVerdict::Passed
    {
        anyhow::bail!("worktree_integration_evidence_mismatch");
    }
    transition(db, lease_id, WorktreeLeaseState::Integrating, now_unix_ms)
}

/// Finish integration and release the lease.
pub fn finish_integration(
    db: &webcodex_store::Database,
    lease_id: &str,
    now_unix_ms: i64,
) -> anyhow::Result<TaskWorktreeLeaseRecord> {
    transition(db, lease_id, WorktreeLeaseState::Released, now_unix_ms)
}
