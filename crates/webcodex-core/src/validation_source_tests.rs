use super::*;

fn fence(generation: u64) -> ValidationSourceFence {
    ValidationSourceFence {
        epoch: "a".repeat(32),
        generation,
        quiescent: true,
    }
}

#[test]
fn uncrossed_observation_is_not_current_source_proof() {
    let start = fence(1);
    let state = ValidationSourceState::observe(Some(&start), Some(&start));
    assert_eq!(
        state.observed_mutation_fence,
        ObservedMutationFence::Uncrossed
    );
    assert_eq!(state.freshness, ValidationFreshness::Unproven);
    assert!(
        serde_json::from_value::<ValidationSourceState>(serde_json::json!({
            "freshness": "current", "observed_mutation_fence": "uncrossed"
        }))
        .is_err()
    );
}

#[test]
fn generation_crossing_catches_reverted_and_noop_attempts() {
    let state = ValidationSourceState::observe(Some(&fence(2)), Some(&fence(4)));
    assert_eq!(state.freshness, ValidationFreshness::Stale);
    assert_eq!(
        state.observed_mutation_fence,
        ObservedMutationFence::Crossed
    );
}

#[test]
fn missing_epoch_restart_active_writer_and_counter_regression_fail_closed() {
    let start = fence(5);
    let mut other = start.clone();
    other.epoch = "b".repeat(32);
    for now in [
        None,
        Some(other),
        Some(fence(4)),
        Some(ValidationSourceFence {
            quiescent: false,
            ..start.clone()
        }),
    ] {
        let state = ValidationSourceState::observe(Some(&start), now.as_ref());
        assert_eq!(state.freshness, ValidationFreshness::Unproven);
        assert_eq!(
            state.observed_mutation_fence,
            ObservedMutationFence::Unknown
        );
    }
    assert_eq!(
        ValidationSourceState::default().observed_mutation_fence,
        ObservedMutationFence::Unknown
    );
}

#[test]
fn malformed_and_oversized_markers_are_not_evidence() {
    let invalid = ValidationSourceFence {
        epoch: "bad".into(),
        ..fence(0)
    };
    assert!(!invalid.is_valid());
    assert!(
        ValidationSourceState::observe(Some(&invalid), Some(&invalid))
            .start_fence
            .is_none()
    );
    assert!(!fence(MAX_SOURCE_GENERATION + 1).is_valid());
}

fn snapshot(
    completeness: VerificationSnapshotCompleteness,
    head: &str,
    tree: &str,
) -> VerificationTreeSnapshot {
    VerificationTreeSnapshot {
        algorithm: VerificationSnapshotAlgorithm::WcVerifyTreeV1,
        completeness,
        ignored_policy: VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
        head_sha: head.to_string(),
        head_tree_sha: "b".repeat(40),
        index_sha256: "c".repeat(64),
        tree_snapshot_sha256: tree.to_string(),
        diff_sha256: None,
        entry_count: 3,
        total_bytes: 128,
        incomplete_reason: None,
    }
}

#[test]
fn current_freshness_requires_complete_matching_pre_post_snapshots() {
    let pre = snapshot(
        VerificationSnapshotCompleteness::Complete,
        &"a".repeat(40),
        &"d".repeat(64),
    );
    let fresh = ValidationFreshness::from_verification_snapshots(Some(&pre), Some(&pre));
    assert_eq!(
        fresh,
        ValidationFreshness::Current {
            algorithm: "wc-verify-tree-v1".to_string(),
            head_sha: "a".repeat(40),
            tree_snapshot_sha256: "d".repeat(64),
            ignored_policy: "exclude_build_caches_only".to_string(),
        }
    );
    let mut changed = pre.clone();
    changed.tree_snapshot_sha256 = "e".repeat(64);
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(Some(&pre), Some(&changed)),
        ValidationFreshness::Stale
    );
    let mut incomplete = pre.clone();
    incomplete.completeness = VerificationSnapshotCompleteness::Incomplete;
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(Some(&incomplete), Some(&incomplete)),
        ValidationFreshness::Unproven
    );
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(None, Some(&pre)),
        ValidationFreshness::Unproven
    );
    let state = ValidationSourceState {
        freshness: fresh.clone(),
        observed_mutation_fence: ObservedMutationFence::Uncrossed,
        start_fence: None,
    };
    let encoded = serde_json::to_value(&state).unwrap();
    assert_eq!(encoded["freshness"]["current"]["head_sha"], "a".repeat(40));
    assert_eq!(
        encoded["freshness"]["current"]["algorithm"],
        "wc-verify-tree-v1"
    );
    let decoded: ValidationSourceState = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded.freshness, fresh);
}

#[test]
fn snapshot_validation_checks_both_sides_and_fence_alignment() {
    let pre = snapshot(
        VerificationSnapshotCompleteness::Complete,
        &"a".repeat(40),
        &"d".repeat(64),
    );
    for break_post in [true, false] {
        let mut bad = pre.clone();
        if break_post {
            bad = snapshot(
                VerificationSnapshotCompleteness::Complete,
                &"a".repeat(40),
                &"d".repeat(64),
            );
        }
        if break_post {
            bad.index_sha256 = "short".to_string();
        } else {
            let mut p = pre.clone();
            p.head_tree_sha = "not-hex".to_string();
            assert_eq!(
                ValidationFreshness::from_verification_snapshots(Some(&p), Some(&pre)),
                ValidationFreshness::Unproven
            );
            continue;
        }
        assert_eq!(
            ValidationFreshness::from_verification_snapshots(Some(&pre), Some(&bad)),
            ValidationFreshness::Unproven
        );
    }
    let mut incomplete_reason = pre.clone();
    incomplete_reason.incomplete_reason = Some("reason".to_string());
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(
            Some(&incomplete_reason),
            Some(&incomplete_reason)
        ),
        ValidationFreshness::Unproven
    );
    let mut index_changed = pre.clone();
    index_changed.index_sha256 = "e".repeat(64);
    assert_eq!(
        ValidationFreshness::from_verification_snapshots(Some(&pre), Some(&index_changed)),
        ValidationFreshness::Stale
    );
    // Pure snapshot-only (no fence evidence) may certify Current.
    let pure = ValidationSourceState::observe_with_verification_snapshots(
        None,
        None,
        Some(&pre),
        Some(&pre),
    );
    assert!(pure.freshness.is_current());
    // With fence evidence present, require a valid uncrossed start fence.
    let start = fence(1);
    let now = fence(2);
    let crossed = ValidationSourceState::observe_with_verification_snapshots(
        Some(&start),
        Some(&now),
        Some(&pre),
        Some(&pre),
    );
    assert_eq!(crossed.freshness, ValidationFreshness::Stale);
    let unknown = ValidationSourceState::observe_with_verification_snapshots(
        Some(&start),
        Some(&start),
        Some(&pre),
        Some(&pre),
    );
    assert!(unknown.freshness.is_current());
    let missing_now = ValidationSourceState::observe_with_verification_snapshots(
        Some(&start),
        None,
        Some(&pre),
        Some(&pre),
    );
    assert_eq!(missing_now.freshness, ValidationFreshness::Unproven);

    // Refreshing an already-Stale state (e.g. proven by pre != post snapshots
    // on an uncrossed fence, or across an unknown/restarted epoch) must remain
    // Stale and never downgrade back to Unproven.
    let mut mutated_post = pre.clone();
    mutated_post.tree_snapshot_sha256 = "f".repeat(64);
    let snapshot_stale = ValidationSourceState::observe_with_verification_snapshots(
        Some(&start),
        Some(&start),
        Some(&pre),
        Some(&mutated_post),
    );
    assert_eq!(snapshot_stale.freshness, ValidationFreshness::Stale);
    let refreshed_uncrossed = ValidationSourceState::refresh_preserving_current(
        &snapshot_stale,
        Some(&start),
        Some(&start),
    );
    assert_eq!(refreshed_uncrossed.freshness, ValidationFreshness::Stale);
    let refreshed_unknown =
        ValidationSourceState::refresh_preserving_current(&snapshot_stale, Some(&start), None);
    assert_eq!(refreshed_unknown.freshness, ValidationFreshness::Stale);
}
