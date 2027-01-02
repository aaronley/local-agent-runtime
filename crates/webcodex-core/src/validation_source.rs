//! Validation source evidence, deliberately weaker than an immutable snapshot.
//!
//! A fence observes potential mutation dispatches in one canonical Project on one
//! live Control runtime. It does not cover arbitrary filesystem/process writes,
//! another Control, Project aliases of the same root, or Runner retargeting.
//! `Current` requires complete Runner-captured pre/post tree snapshots that
//! match byte-for-byte; fence-only evidence remains `Unproven`/`Stale`.

use crate::control_plane::{
    VerificationIgnoredPolicy, VerificationSnapshotAlgorithm, VerificationSnapshotCompleteness,
    VerificationTreeSnapshot,
};
use serde::{Deserialize, Serialize};

pub const MAX_SOURCE_GENERATION: u64 = (1u64 << 53) - 1;

/// Server-minted observation marker, not authority, retry, or execution identity.
/// The random epoch belongs to one registry entry for one resolved Project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationSourceFence {
    pub epoch: String,
    pub generation: u64,
    pub quiescent: bool,
}

impl ValidationSourceFence {
    pub fn is_valid(&self) -> bool {
        self.epoch.len() == 32
            && self.epoch.bytes().all(|b| b.is_ascii_hexdigit())
            && self.generation <= MAX_SOURCE_GENERATION
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedMutationFence {
    Uncrossed,
    Crossed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationFreshness {
    Unproven,
    Stale,
    Current {
        algorithm: String,
        head_sha: String,
        tree_snapshot_sha256: String,
        ignored_policy: String,
    },
}

impl ValidationFreshness {
    pub fn is_current(&self) -> bool {
        matches!(self, Self::Current { .. })
    }

    /// Derives freshness strictly from Runner-captured complete pre/post tree
    /// snapshots. Any absent/incomplete snapshot fails closed to `Unproven`;
    /// complete but unequal snapshots fail closed to `Stale`.
    pub fn from_verification_snapshots(
        pre: Option<&VerificationTreeSnapshot>,
        post: Option<&VerificationTreeSnapshot>,
    ) -> Self {
        let (Some(pre), Some(post)) = (pre, post) else {
            return Self::Unproven;
        };
        if !snapshot_is_well_formed(pre) || !snapshot_is_well_formed(post) {
            return Self::Unproven;
        }
        if pre.algorithm != post.algorithm
            || pre.ignored_policy != post.ignored_policy
            || pre.head_sha != post.head_sha
            || pre.head_tree_sha != post.head_tree_sha
            || pre.index_sha256 != post.index_sha256
            || pre.tree_snapshot_sha256 != post.tree_snapshot_sha256
        {
            return Self::Stale;
        }
        Self::Current {
            algorithm: pre.algorithm.as_str().to_string(),
            head_sha: pre.head_sha.clone(),
            tree_snapshot_sha256: pre.tree_snapshot_sha256.clone(),
            ignored_policy: pre.ignored_policy.as_str().to_string(),
        }
    }
}

/// Execution pass/fail is separate. This projection NEVER certifies current
/// source. Missing/legacy evidence and loss of an epoch are explicitly unproven.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationSourceState {
    pub freshness: ValidationFreshness,
    pub observed_mutation_fence: ObservedMutationFence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_fence: Option<ValidationSourceFence>,
}

impl Default for ValidationSourceState {
    fn default() -> Self {
        Self::observe(None, None)
    }
}

impl ValidationSourceState {
    pub fn observe(
        start: Option<&ValidationSourceFence>,
        now: Option<&ValidationSourceFence>,
    ) -> Self {
        let start = start.filter(|fence| fence.is_valid());
        let observation = fence_observation(start, now);
        Self {
            freshness: if observation == ObservedMutationFence::Crossed {
                ValidationFreshness::Stale
            } else {
                ValidationFreshness::Unproven
            },
            observed_mutation_fence: observation,
            start_fence: start.cloned(),
        }
    }

    pub fn observe_with_verification_snapshots(
        start: Option<&ValidationSourceFence>,
        now: Option<&ValidationSourceFence>,
        pre: Option<&VerificationTreeSnapshot>,
        post: Option<&VerificationTreeSnapshot>,
    ) -> Self {
        let has_fence_evidence = start.is_some() || now.is_some();
        let start = start.filter(|fence| fence.is_valid());
        let observation = fence_observation(start, now);
        let freshness = if observation == ObservedMutationFence::Crossed {
            ValidationFreshness::Stale
        } else if has_fence_evidence {
            if observation == ObservedMutationFence::Uncrossed && start.is_some() {
                ValidationFreshness::from_verification_snapshots(pre, post)
            } else {
                ValidationFreshness::Unproven
            }
        } else {
            ValidationFreshness::from_verification_snapshots(pre, post)
        };
        Self {
            freshness,
            observed_mutation_fence: observation,
            start_fence: start.cloned(),
        }
    }

    /// Refreshes a previously recorded state against the current fence while
    /// preserving `Stale` monotonically and preserving `Current` only when the
    /// original fence still proves no potential mutation crossed. Any
    /// advance/unknown/regression fails closed.
    pub fn refresh_preserving_current(
        previous: &Self,
        start: Option<&ValidationSourceFence>,
        now: Option<&ValidationSourceFence>,
    ) -> Self {
        if previous.freshness == ValidationFreshness::Stale {
            return previous.clone();
        }
        if !previous.freshness.is_current() {
            return Self::observe(start, now);
        }
        let start = start.filter(|fence| fence.is_valid());
        let observation = fence_observation(start, now);
        match observation {
            ObservedMutationFence::Crossed => Self {
                freshness: ValidationFreshness::Stale,
                observed_mutation_fence: observation,
                start_fence: start.cloned(),
            },
            ObservedMutationFence::Uncrossed if start.is_some() => Self {
                freshness: previous.freshness.clone(),
                observed_mutation_fence: observation,
                start_fence: start.cloned(),
            },
            _ => Self {
                freshness: ValidationFreshness::Unproven,
                observed_mutation_fence: observation,
                start_fence: start.cloned(),
            },
        }
    }
}

fn is_hex_digest(value: &str, lengths: &[usize]) -> bool {
    lengths.contains(&value.len()) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn snapshot_is_well_formed(snapshot: &VerificationTreeSnapshot) -> bool {
    snapshot.is_complete()
        && snapshot.incomplete_reason.is_none()
        && snapshot.algorithm == VerificationSnapshotAlgorithm::WcVerifyTreeV1
        && matches!(
            snapshot.ignored_policy,
            VerificationIgnoredPolicy::ExcludeBuildCachesOnly
                | VerificationIgnoredPolicy::StrictAllNonGit
        )
        && snapshot.completeness == VerificationSnapshotCompleteness::Complete
        && is_hex_digest(&snapshot.head_sha, &[40, 64])
        && is_hex_digest(&snapshot.head_tree_sha, &[40, 64])
        && is_hex_digest(&snapshot.index_sha256, &[64])
        && is_hex_digest(&snapshot.tree_snapshot_sha256, &[64])
}

fn fence_observation(
    start: Option<&ValidationSourceFence>,
    now: Option<&ValidationSourceFence>,
) -> ObservedMutationFence {
    match (start, now.filter(|fence| fence.is_valid())) {
        (Some(start), Some(now)) if start.epoch == now.epoch => {
            if now.generation > start.generation {
                ObservedMutationFence::Crossed
            } else if now.generation == start.generation && start.quiescent && now.quiescent {
                ObservedMutationFence::Uncrossed
            } else {
                ObservedMutationFence::Unknown
            }
        }
        _ => ObservedMutationFence::Unknown,
    }
}

#[cfg(test)]
#[path = "validation_source_tests.rs"]
mod tests;
