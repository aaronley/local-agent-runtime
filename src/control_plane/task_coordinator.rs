//! Task-coordinator boundary: roles, write-scope disjointness, diff-scope
//! checks, structured handoff payloads and independent reviewer assignment.

use webcodex_core::control_plane::{ControlTaskRole, ReviewerVerdict};
use webcodex_store::ensure_write_scopes_disjoint;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskHandoff {
    pub task_id: String,
    pub attempt_id: String,
    pub attempt_fence: String,
    pub summary: String,
    pub changed_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailureReturn {
    pub task_id: String,
    pub attempt_id: String,
    pub failure_class: String,
    pub message: String,
}

/// Validate that a role string is one of the closed control-plane roles.
pub fn parse_role(raw: &str) -> Option<ControlTaskRole> {
    match raw {
        "implementer" => Some(ControlTaskRole::Implementer),
        "reviewer" => Some(ControlTaskRole::Reviewer),
        "verifier" => Some(ControlTaskRole::Verifier),
        _ => None,
    }
}

/// Non-overlapping input whitelist check using the store's normalized scope
/// overlap rules (exact, directory prefix and glob patterns).
pub fn ensure_input_whitelist_disjoint(left: &[String], right: &[String]) -> anyhow::Result<()> {
    ensure_write_scopes_disjoint(left, right).map_err(anyhow::Error::from)
}

/// Verify that every observed changed path falls inside the task's declared
/// `input_whitelist`. Fails closed on unparseable/absolute paths.
pub fn verify_diff_scope(
    input_whitelist: &[String],
    changed_paths: &[String],
) -> anyhow::Result<()> {
    for changed in changed_paths {
        let normalized = changed.replace('\\', "/");
        if normalized.starts_with('/')
            || normalized.contains("..")
            || normalized.split('/').any(|segment| segment == "..")
        {
            anyhow::bail!("diff_scope_outside_whitelist");
        }
        let allowed = input_whitelist.iter().any(|pattern| {
            let pattern = pattern.replace('\\', "/");
            if let Some(prefix) = pattern.strip_suffix("/**") {
                normalized == prefix || normalized.starts_with(&format!("{prefix}/"))
            } else if pattern.contains('*') {
                wildcard_match(&pattern, &normalized)
            } else {
                normalized == pattern || normalized.starts_with(&format!("{pattern}/"))
            }
        });
        if !allowed {
            anyhow::bail!("diff_scope_outside_whitelist");
        }
    }
    Ok(())
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = value.chars().collect();
    let (mut p, mut v) = (0usize, 0usize);
    let (mut star, mut matched) = (None, 0usize);
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            matched = v;
            p += 1;
        } else if let Some(star_index) = star {
            p = star_index + 1;
            matched += 1;
            v = matched;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Independent reviewer assignment: reviewer must be a non-empty distinct
/// agent from the implementer assignee.
pub fn validate_independent_reviewer(
    assignee_agent_id: &str,
    reviewer_agent_id: &str,
) -> anyhow::Result<()> {
    if reviewer_agent_id.trim().is_empty() || reviewer_agent_id == assignee_agent_id {
        anyhow::bail!("independent_review_required_unmet");
    }
    Ok(())
}

pub fn parse_reviewer_verdict(raw: &str) -> Option<ReviewerVerdict> {
    match raw {
        "none" => Some(ReviewerVerdict::None),
        "pending" => Some(ReviewerVerdict::Pending),
        "approved" => Some(ReviewerVerdict::Approved),
        "changes_requested" => Some(ReviewerVerdict::ChangesRequested),
        "blocked" => Some(ReviewerVerdict::Blocked),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_scope_is_enforced_fail_closed() {
        let whitelist = vec!["src/**".to_string(), "docs/plan.md".to_string()];
        assert!(verify_diff_scope(&whitelist, &["src/lib.rs".into()]).is_ok());
        assert!(verify_diff_scope(&whitelist, &["docs/plan.md".into()]).is_ok());
        assert!(verify_diff_scope(&whitelist, &["../outside.rs".into()]).is_err());
        assert!(verify_diff_scope(&whitelist, &["tests/other.rs".into()]).is_err());
    }

    #[test]
    fn reviewer_must_be_independent() {
        assert!(validate_independent_reviewer("agent-a", "agent-a").is_err());
        assert!(validate_independent_reviewer("agent-a", "agent-b").is_ok());
    }

    #[test]
    fn whitelist_scopes_must_be_disjoint() {
        assert!(ensure_input_whitelist_disjoint(
            &["src/a.rs".to_string()],
            &["src/b.rs".to_string()]
        )
        .is_ok());
        assert!(ensure_input_whitelist_disjoint(
            &["src/**".to_string()],
            &["src/a.rs".to_string()]
        )
        .is_err());
    }
}
