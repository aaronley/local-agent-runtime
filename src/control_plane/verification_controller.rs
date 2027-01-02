//! Capability-gated sandboxed verification and immutable evidence recording.

use webcodex_core::control_plane::{
    ReviewerVerdict, VerificationIgnoredPolicy, VerificationSnapshotCompleteness,
    VerificationVerdict,
};
use webcodex_core::runner_protocol::RUNNER_CAPABILITY_VERIFICATION_SNAPSHOT_V1;
use webcodex_store::{Database, NewVerificationEvidence, VerificationEvidenceRecord};

/// The only capability accepted for Wave 2 snapshot-producing validation.
pub const REQUIRED_VERIFICATION_CAPABILITY: &str = RUNNER_CAPABILITY_VERIFICATION_SNAPSHOT_V1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationSnapshotBinding {
    pub pre_head_sha: String,
    pub post_head_sha: String,
    pub pre_tree_snapshot_sha256: String,
    pub post_tree_snapshot_sha256: String,
    pub diff_sha256: Option<String>,
    pub ignored_policy: VerificationIgnoredPolicy,
    pub completeness: VerificationSnapshotCompleteness,
    pub runner_id: String,
}

impl VerificationSnapshotBinding {
    /// Freshness is Current only when both complete snapshots match exactly.
    pub fn freshness_is_current(&self) -> bool {
        self.completeness == VerificationSnapshotCompleteness::Complete
            && self.pre_head_sha == self.post_head_sha
            && self.pre_tree_snapshot_sha256 == self.post_tree_snapshot_sha256
    }
}

/// Capability-gated validation bridge request marker: verification capture
/// always requests tree snapshots and an explicit ignored policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationCaptureRequest {
    pub capture_verification_snapshot: Option<bool>,
    pub ignored_policy: VerificationIgnoredPolicy,
    pub capability: &'static str,
}

impl Default for VerificationCaptureRequest {
    fn default() -> Self {
        Self {
            capture_verification_snapshot: Some(true),
            ignored_policy: VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
            capability: REQUIRED_VERIFICATION_CAPABILITY,
        }
    }
}

pub fn record_evidence(
    db: &Database,
    evidence: &NewVerificationEvidence,
    now_unix_ms: i64,
) -> anyhow::Result<VerificationEvidenceRecord> {
    db.record_verification_evidence(evidence, now_unix_ms)
}

/// Build and persist immutable evidence, enforcing independent review rules
/// before the store's fail-closed insert.
#[allow(clippy::too_many_arguments)]
pub fn record_verified_completion(
    db: &Database,
    task_id: &str,
    attempt_id: &str,
    attempt_fence: &str,
    lease_id: Option<&str>,
    assignee_agent_id: &str,
    require_independent_review: bool,
    reviewer_agent_id: Option<&str>,
    reviewer_verdict: ReviewerVerdict,
    snapshot: &VerificationSnapshotBinding,
    now_unix_ms: i64,
) -> anyhow::Result<VerificationEvidenceRecord> {
    if require_independent_review {
        let reviewer = reviewer_agent_id.unwrap_or("");
        if reviewer.trim().is_empty() || reviewer == assignee_agent_id {
            anyhow::bail!("independent_review_required_unmet");
        }
        if reviewer_verdict != ReviewerVerdict::Approved {
            anyhow::bail!("independent_review_required_unmet");
        }
    }
    let verdict = if snapshot.freshness_is_current() {
        VerificationVerdict::Passed
    } else {
        VerificationVerdict::Stale
    };
    let evidence = NewVerificationEvidence {
        task_id: task_id.to_string(),
        attempt_id: attempt_id.to_string(),
        attempt_fence: attempt_fence.to_string(),
        run_id: None,
        lease_id: lease_id.map(str::to_string),
        runner_id: snapshot.runner_id.clone(),
        snapshot_algorithm:
            webcodex_core::control_plane::VerificationSnapshotAlgorithm::WcVerifyTreeV1,
        completeness: snapshot.completeness,
        ignored_policy: snapshot.ignored_policy,
        pre_head_sha: snapshot.pre_head_sha.clone(),
        post_head_sha: snapshot.post_head_sha.clone(),
        live_head_sha: lease_id.map(|_| snapshot.post_head_sha.clone()),
        pre_tree_snapshot_sha256: snapshot.pre_tree_snapshot_sha256.clone(),
        post_tree_snapshot_sha256: snapshot.post_tree_snapshot_sha256.clone(),
        live_tree_snapshot_sha256: lease_id.map(|_| snapshot.post_tree_snapshot_sha256.clone()),
        pre_snapshot_json: None,
        post_snapshot_json: None,
        live_snapshot_json: None,
        diff_sha256: snapshot.diff_sha256.clone(),
        validation_summary_json: None,
        verdict,
        reviewer_agent_id: reviewer_agent_id.map(str::to_string),
        reviewer_verdict,
    };
    db.record_verification_evidence(&evidence, now_unix_ms)
}
