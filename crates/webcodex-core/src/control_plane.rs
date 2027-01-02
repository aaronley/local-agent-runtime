//! Typed Phase 3 autonomous-agent control-plane contracts.
//!
//! This module is deliberately side-effect free. Control plans are approval
//! envelopes only and confer zero execution authority. Task-node roles are
//! routing/instruction metadata and must never participate in authority checks.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const PLAN_APPROVAL_BINDING_PREFIX: &str = "webcodex-plan-approval-v1\0";
pub const ACP_PERMISSION_BINDING_PREFIX: &str = "webcodex-acp-perm-v1\0";
pub const BUDGET_TOPUP_BINDING_PREFIX: &str = "webcodex-budget-topup-v1\0";

pub const MAX_CONTROL_PLAN_STEPS: usize = 64;
pub const MAX_TASK_DEPENDENCIES: usize = 16;
pub const MAX_INPUT_WHITELIST_ENTRIES: usize = 64;
pub const MAX_INPUT_WHITELIST_PATH_CHARS: usize = 512;
pub const MAX_VALIDATION_ADAPTER_IDS: usize = 16;
pub const MAX_BUDGET_SOFT_WARN_PCT: u8 = 100;
pub const MAX_CONTROL_TRANSITIONS_PER_TASK: usize = 128;
pub const MAX_VERIFICATION_EVIDENCE_PER_TASK: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlPlaneTaskState {
    Draft,
    Planned,
    Approved,
    Queued,
    Running,
    AwaitingInput,
    AwaitingApproval,
    Verifying,
    Completed,
    Failed,
    Cancelled,
    OutcomeUnknown,
}

impl ControlPlaneTaskState {
    pub const ALL: [Self; 12] = [
        Self::Draft,
        Self::Planned,
        Self::Approved,
        Self::Queued,
        Self::Running,
        Self::AwaitingInput,
        Self::AwaitingApproval,
        Self::Verifying,
        Self::Completed,
        Self::Failed,
        Self::Cancelled,
        Self::OutcomeUnknown,
    ];

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Planned => "planned",
            Self::Approved => "approved",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::AwaitingInput => "awaiting_input",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Verifying => "verifying",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::OutcomeUnknown => "outcome_unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlPlanApprovalStatus {
    Draft,
    Planned,
    Approved,
    Superseded,
    Cancelled,
}

impl ControlPlanApprovalStatus {
    pub fn is_active(self) -> bool {
        matches!(self, Self::Draft | Self::Planned | Self::Approved)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Planned => "planned",
            Self::Approved => "approved",
            Self::Superseded => "superseded",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Per-task-node routing/instruction metadata only. Never an Agent identity or
/// permission grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlTaskRole {
    Implementer,
    Reviewer,
    Verifier,
}

impl ControlTaskRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Implementer => "implementer",
            Self::Reviewer => "reviewer",
            Self::Verifier => "verifier",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskDependencyKind {
    FinishToStart,
}

impl TaskDependencyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FinishToStart => "finish_to_start",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeLeaseState {
    Provisioning,
    Active,
    VerifyingQuiesced,
    Integrating,
    Released,
    Orphaned,
    Removed,
}

impl WorktreeLeaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Active => "active",
            Self::VerifyingQuiesced => "verifying_quiesced",
            Self::Integrating => "integrating",
            Self::Released => "released",
            Self::Orphaned => "orphaned",
            Self::Removed => "removed",
        }
    }

    pub fn is_live(self) -> bool {
        matches!(
            self,
            Self::Provisioning
                | Self::Active
                | Self::VerifyingQuiesced
                | Self::Integrating
                | Self::Orphaned
        )
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        use WorktreeLeaseState::*;
        matches!(
            (self, next),
            (Provisioning, Active)
                | (Provisioning, Orphaned)
                | (Provisioning, Released)
                | (Active, VerifyingQuiesced)
                | (Active, Integrating)
                | (Active, Orphaned)
                | (Active, Released)
                | (VerifyingQuiesced, Active)
                | (VerifyingQuiesced, Integrating)
                | (VerifyingQuiesced, Orphaned)
                | (VerifyingQuiesced, Released)
                | (Integrating, Active)
                | (Integrating, VerifyingQuiesced)
                | (Integrating, Released)
                | (Integrating, Orphaned)
                | (Orphaned, Active)
                | (Orphaned, Released)
                | (Orphaned, Removed)
                | (Released, Removed)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetScopeKind {
    Goal,
    Task,
    Attempt,
}

impl BudgetScopeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Goal => "goal",
            Self::Task => "task",
            Self::Attempt => "attempt",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetExhaustionAction {
    AwaitApproval,
    Fail,
}

impl BudgetExhaustionAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AwaitApproval => "await_approval",
            Self::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetStatus {
    Active,
    Warned,
    Exhausted,
}

impl BudgetStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Warned => "warned",
            Self::Exhausted => "exhausted",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOrigin {
    ToolGate,
    PlanApproval,
    AcpPermission,
    BudgetTopup,
}

impl ApprovalOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolGate => "tool_gate",
            Self::PlanApproval => "plan_approval",
            Self::AcpPermission => "acp_permission",
            Self::BudgetTopup => "budget_topup",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tool_gate" => Some(Self::ToolGate),
            "plan_approval" => Some(Self::PlanApproval),
            "acp_permission" => Some(Self::AcpPermission),
            "budget_topup" => Some(Self::BudgetTopup),
            _ => None,
        }
    }

    pub fn binding_prefix(self) -> Option<&'static str> {
        match self {
            Self::ToolGate => None,
            Self::PlanApproval => Some(PLAN_APPROVAL_BINDING_PREFIX),
            Self::AcpPermission => Some(ACP_PERMISSION_BINDING_PREFIX),
            Self::BudgetTopup => Some(BUDGET_TOPUP_BINDING_PREFIX),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VerificationSnapshotAlgorithm {
    #[serde(rename = "wc-verify-tree-v1")]
    WcVerifyTreeV1,
}

impl VerificationSnapshotAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WcVerifyTreeV1 => "wc-verify-tree-v1",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationSnapshotCompleteness {
    Complete,
    Incomplete,
}

impl VerificationSnapshotCompleteness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Incomplete => "incomplete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationIgnoredPolicy {
    ExcludeBuildCachesOnly,
    StrictAllNonGit,
}

impl VerificationIgnoredPolicy {
    pub const DEFAULT: Self = Self::ExcludeBuildCachesOnly;

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExcludeBuildCachesOnly => "exclude_build_caches_only",
            Self::StrictAllNonGit => "strict_all_non_git",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "exclude_build_caches_only" => Some(Self::ExcludeBuildCachesOnly),
            "strict_all_non_git" => Some(Self::StrictAllNonGit),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationVerdict {
    Passed,
    Failed,
    Stale,
    Unproven,
}

impl VerificationVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Stale => "stale",
            Self::Unproven => "unproven",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewerVerdict {
    None,
    Pending,
    Approved,
    ChangesRequested,
    Blocked,
}

impl ReviewerVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::ChangesRequested => "changes_requested",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationTreeSnapshot {
    pub algorithm: VerificationSnapshotAlgorithm,
    pub completeness: VerificationSnapshotCompleteness,
    pub ignored_policy: VerificationIgnoredPolicy,
    pub head_sha: String,
    pub head_tree_sha: String,
    pub index_sha256: String,
    pub tree_snapshot_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_sha256: Option<String>,
    pub entry_count: u64,
    pub total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<String>,
}

impl VerificationTreeSnapshot {
    pub const fn is_complete(&self) -> bool {
        matches!(
            self.completeness,
            VerificationSnapshotCompleteness::Complete
        )
    }

    pub fn same_complete_tree(&self, other: &Self) -> bool {
        self.is_complete()
            && other.is_complete()
            && self.algorithm == other.algorithm
            && self.ignored_policy == other.ignored_policy
            && self.head_sha == other.head_sha
            && self.head_tree_sha == other.head_tree_sha
            && self.tree_snapshot_sha256 == other.tree_snapshot_sha256
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotIncompleteError {
    pub reason: String,
}

impl SnapshotIncompleteError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for SnapshotIncompleteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "verification snapshot incomplete: {}", self.reason)
    }
}

impl std::error::Error for SnapshotIncompleteError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlanProjectBinding {
    pub project_id: String,
    pub policy_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlanStep {
    pub step_id: String,
    pub title: String,
    #[serde(default)]
    pub instructions: String,
    pub role: ControlTaskRole,
    #[serde(default)]
    pub input_whitelist: Vec<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub require_independent_review: bool,
    #[serde(default)]
    pub verification_required: bool,
    #[serde(default)]
    pub validation_adapter_ids: Vec<String>,
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u8,
}

fn default_max_attempts() -> u8 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlanStoppingConditions {
    #[serde(default = "default_true")]
    pub stop_on_failure: bool,
    #[serde(default = "default_true")]
    pub require_all_steps: bool,
    #[serde(default)]
    pub max_total_failed_steps: Option<u32>,
}

fn default_true() -> bool {
    true
}

impl Default for ControlPlanStoppingConditions {
    fn default() -> Self {
        Self {
            stop_on_failure: true,
            require_all_steps: true,
            max_total_failed_steps: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlanSpec {
    pub steps: Vec<ControlPlanStep>,
    #[serde(default)]
    pub project_bindings: Vec<ControlPlanProjectBinding>,
    #[serde(default)]
    pub stopping_conditions: ControlPlanStoppingConditions,
}

impl ControlPlanSpec {
    pub fn validate(&self) -> Result<(), String> {
        if self.steps.is_empty() || self.steps.len() > MAX_CONTROL_PLAN_STEPS {
            return Err("control plan steps must be 1..=64".to_string());
        }
        if self.project_bindings.len() > MAX_CONTROL_PLAN_STEPS {
            return Err("control plan project bindings exceed cap".to_string());
        }
        let mut step_ids = std::collections::BTreeSet::new();
        let mut project_ids = std::collections::BTreeSet::new();
        for binding in &self.project_bindings {
            if binding.project_id.trim().is_empty()
                || binding.project_id.len() > 256
                || !project_ids.insert(binding.project_id.as_str())
            {
                return Err("invalid or duplicate project binding".to_string());
            }
        }
        for step in &self.steps {
            let step_id = step.step_id.trim();
            if step_id.is_empty()
                || step_id.len() > 128
                || step_id != step.step_id
                || !step_ids.insert(step_id.to_string())
            {
                return Err("invalid or duplicate step_id".to_string());
            }
            if step.title.trim().is_empty() || step.title.len() > 256 {
                return Err("invalid step title".to_string());
            }
            if step.instructions.len() > 8192 {
                return Err("step instructions exceed cap".to_string());
            }
            if step.input_whitelist.len() > MAX_INPUT_WHITELIST_ENTRIES {
                return Err("input_whitelist exceeds cap".to_string());
            }
            for path in &step.input_whitelist {
                validate_input_whitelist_path(path)?;
            }
            if step.depends_on.len() > MAX_TASK_DEPENDENCIES {
                return Err("depends_on exceeds cap".to_string());
            }
            let mut deps = std::collections::BTreeSet::new();
            for dep in &step.depends_on {
                if dep == &step.step_id || !deps.insert(dep.as_str()) {
                    return Err("invalid depends_on entry".to_string());
                }
            }
            if step.max_attempts == 0 || step.max_attempts > 16 {
                return Err("max_attempts must be 1..=16".to_string());
            }
            if step.validation_adapter_ids.len() > MAX_VALIDATION_ADAPTER_IDS {
                return Err("validation_adapter_ids exceeds cap".to_string());
            }
            let mut adapters = std::collections::BTreeSet::new();
            for adapter in &step.validation_adapter_ids {
                if adapter.trim().is_empty()
                    || adapter.len() > 128
                    || adapter.chars().any(|c| c.is_whitespace() || c.is_control())
                    || !adapters.insert(adapter.as_str())
                {
                    return Err("invalid or duplicate validation adapter id".to_string());
                }
            }
        }
        for step in &self.steps {
            for dep in &step.depends_on {
                if !step_ids.contains(dep) {
                    return Err("depends_on references unknown step".to_string());
                }
            }
        }
        // Cycle check over step graph.
        let mut visiting = std::collections::BTreeSet::new();
        let mut visited = std::collections::BTreeSet::new();
        for step in &self.steps {
            if !visited.contains(step.step_id.as_str()) {
                Self::visit_step(step, &self.steps, &mut visiting, &mut visited)?;
            }
        }
        Ok(())
    }

    fn visit_step<'a>(
        step: &'a ControlPlanStep,
        steps: &'a [ControlPlanStep],
        visiting: &mut std::collections::BTreeSet<&'a str>,
        visited: &mut std::collections::BTreeSet<&'a str>,
    ) -> Result<(), String> {
        if visited.contains(step.step_id.as_str()) {
            return Ok(());
        }
        if !visiting.insert(step.step_id.as_str()) {
            return Err("control plan dependency cycle".to_string());
        }
        for dep in &step.depends_on {
            if let Some(next) = steps.iter().find(|candidate| &candidate.step_id == dep) {
                Self::visit_step(next, steps, visiting, visited)?;
            }
        }
        visiting.remove(step.step_id.as_str());
        visited.insert(step.step_id.as_str());
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanApprovalOriginBinding {
    pub plan_id: String,
    pub goal_id: String,
    pub goal_revision: u64,
    pub plan_spec_sha256: String,
    pub project_bindings: Vec<ControlPlanProjectBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcpPermissionOriginBinding {
    pub run_id: String,
    pub provider_instance_id: String,
    pub session_id: String,
    pub rpc_request_id: String,
    pub tool_call_hash: String,
    pub option_id: String,
    pub attempt_fence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetCapDimension {
    MaxWallTimeSecs,
    MaxToolCalls,
    MaxArtifactBytes,
    MaxTokensTotal,
    MaxCostUsdMicros,
}

impl BudgetCapDimension {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MaxWallTimeSecs => "max_wall_time_secs",
            Self::MaxToolCalls => "max_tool_calls",
            Self::MaxArtifactBytes => "max_artifact_bytes",
            Self::MaxTokensTotal => "max_tokens_total",
            Self::MaxCostUsdMicros => "max_cost_usd_micros",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetTopupOriginBinding {
    pub budget_id: String,
    pub scope_kind: BudgetScopeKind,
    pub scope_id: String,
    pub attempt_id: String,
    pub cap_delta: u64,
    pub expected_status: BudgetStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimension: Option<BudgetCapDimension>,
}

/// Shared validator for project-relative path patterns used by control-plan
/// input whitelists and worktree write scopes. Accepts `/` and `\` separators
/// and glob characters, but rejects traversal, drive/absolute prefixes,
/// control bytes, Windows trailing dot/space segments, and reserved device
/// names.
pub fn validate_safe_relative_path_pattern(path: &str, max_chars: usize) -> Result<(), String> {
    if path.is_empty() || path.trim().is_empty() || path != path.trim() || path.len() > max_chars {
        return Err("invalid relative path pattern".to_string());
    }
    if path.starts_with('/')
        || path.starts_with('\\')
        || path.contains(':')
        || path.contains('\0')
        || path.chars().any(char::is_control)
    {
        return Err("unsafe relative path pattern".to_string());
    }
    for segment in path.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            return Err("invalid relative path segment".to_string());
        }
        if segment != segment.trim() || segment.ends_with('.') || segment.ends_with(' ') {
            return Err("invalid whitespace or trailing dot in path segment".to_string());
        }
        if segment.split(['.', ' ']).next().is_some_and(|stem| {
            let upper = stem.to_ascii_uppercase();
            matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || (upper.len() == 4
                    && (upper.starts_with("COM") || upper.starts_with("LPT"))
                    && upper.as_bytes()[3].is_ascii_digit()
                    && upper.as_bytes()[3] != b'0')
        }) {
            return Err("reserved Windows device name in path segment".to_string());
        }
    }
    for segment in path.split(['/', '\\']) {
        if segment == ".." {
            return Err("path traversal segment is forbidden".to_string());
        }
    }
    Ok(())
}

pub fn validate_input_whitelist_path(path: &str) -> Result<(), String> {
    validate_safe_relative_path_pattern(path, MAX_INPUT_WHITELIST_PATH_CHARS)
}

/// Canonical JSON encoding: object keys sorted bytewise, no insignificant
/// whitespace, arrays recursive.
pub fn canonical_json(value: &Value) -> String {
    let mut output = Vec::new();
    write_canonical_json(value, &mut output);
    String::from_utf8(output).unwrap_or_default()
}

fn write_canonical_json(value: &Value, output: &mut Vec<u8>) {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(true) => output.extend_from_slice(b"true"),
        Value::Bool(false) => output.extend_from_slice(b"false"),
        Value::Number(number) => output.extend_from_slice(number.to_string().as_bytes()),
        Value::String(string) => {
            if let Ok(encoded) = serde_json::to_vec(string) {
                output.extend_from_slice(&encoded);
            }
        }
        Value::Array(items) => {
            output.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                write_canonical_json(item, output);
            }
            output.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            output.push(b'{');
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    output.push(b',');
                }
                if let Ok(encoded) = serde_json::to_vec(key) {
                    output.extend_from_slice(&encoded);
                }
                output.push(b':');
                write_canonical_json(&map[key], output);
            }
            output.push(b'}');
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

/// Domain-separated binding hash over canonical JSON. `tool_gate` has no
/// origin-binding hash and must use its Phase 2 execution binding instead.
pub fn origin_binding_sha256_for_value(origin: ApprovalOrigin, binding: &Value) -> Option<String> {
    let prefix = origin.binding_prefix()?;
    let canonical = canonical_json(binding);
    let mut input = Vec::with_capacity(prefix.len() + canonical.len());
    input.extend_from_slice(prefix.as_bytes());
    input.extend_from_slice(canonical.as_bytes());
    Some(sha256_hex(&input))
}

pub fn origin_binding_sha256_from_json(
    origin: ApprovalOrigin,
    binding_json: &str,
) -> Result<Option<String>, serde_json::Error> {
    if origin.binding_prefix().is_none() {
        return Ok(None);
    }
    let value: Value = serde_json::from_str(binding_json)?;
    Ok(origin_binding_sha256_for_value(origin, &value))
}

pub fn plan_approval_binding_sha256(
    binding: &PlanApprovalOriginBinding,
) -> Result<String, serde_json::Error> {
    let value = serde_json::to_value(binding)?;
    Ok(origin_binding_sha256_for_value(ApprovalOrigin::PlanApproval, &value).unwrap_or_default())
}

pub fn acp_permission_binding_sha256(
    binding: &AcpPermissionOriginBinding,
) -> Result<String, serde_json::Error> {
    let value = serde_json::to_value(binding)?;
    Ok(origin_binding_sha256_for_value(ApprovalOrigin::AcpPermission, &value).unwrap_or_default())
}

pub fn budget_topup_binding_sha256(
    binding: &BudgetTopupOriginBinding,
) -> Result<String, serde_json::Error> {
    let value = serde_json::to_value(binding)?;
    Ok(origin_binding_sha256_for_value(ApprovalOrigin::BudgetTopup, &value).unwrap_or_default())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsdMicrosParseError {
    UnsupportedCurrency,
    MalformedAmount,
    TooManyFractionalDigits,
    Overflow,
}

impl std::fmt::Display for UsdMicrosParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedCurrency => write!(f, "unsupported currency"),
            Self::MalformedAmount => write!(f, "malformed USD amount"),
            Self::TooManyFractionalDigits => write!(f, "USD amount exceeds micro precision"),
            Self::Overflow => write!(f, "USD amount overflow"),
        }
    }
}

impl std::error::Error for UsdMicrosParseError {}

/// Parses an exact decimal USD amount into integer micro-USD. Never uses
/// floating point and rejects negative, malformed, over-precise, and
/// overflowing values.
pub fn parse_usd_micros_exact(amount: &str, currency: &str) -> Result<u64, UsdMicrosParseError> {
    if currency != "USD" {
        return Err(UsdMicrosParseError::UnsupportedCurrency);
    }
    if amount.is_empty() || !amount.is_ascii() {
        return Err(UsdMicrosParseError::MalformedAmount);
    }
    let (whole, fraction) = match amount.split_once('.') {
        Some((whole, fraction)) => {
            if fraction.contains('.') || whole.is_empty() || fraction.is_empty() {
                return Err(UsdMicrosParseError::MalformedAmount);
            }
            (whole, Some(fraction))
        }
        None => (amount, None),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UsdMicrosParseError::MalformedAmount);
    }
    let mut whole_value = 0u64;
    for byte in whole.bytes() {
        whole_value = whole_value
            .checked_mul(10)
            .and_then(|value| value.checked_add(u64::from(byte - b'0')))
            .ok_or(UsdMicrosParseError::Overflow)?;
    }
    let mut fraction_value = 0u64;
    if let Some(fraction) = fraction {
        if !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return Err(UsdMicrosParseError::MalformedAmount);
        }
        if fraction.len() > 6 {
            return Err(UsdMicrosParseError::TooManyFractionalDigits);
        }
        fraction_value = 0;
        for byte in fraction.bytes() {
            fraction_value = fraction_value * 10 + u64::from(byte - b'0');
        }
        for _ in fraction.len()..6 {
            fraction_value *= 10;
        }
    }
    whole_value
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(fraction_value))
        .ok_or(UsdMicrosParseError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn task_state_projection_is_exactly_twelve_states() {
        let mut names = std::collections::BTreeSet::new();
        for state in ControlPlaneTaskState::ALL {
            assert!(names.insert(state.as_str()));
        }
        assert_eq!(names.len(), 12);
        assert!(ControlPlaneTaskState::Completed.is_terminal());
        assert!(!ControlPlaneTaskState::OutcomeUnknown.is_terminal());
    }

    #[test]
    fn usd_micros_parser_is_exact_and_fail_closed() {
        assert_eq!(parse_usd_micros_exact("0", "USD"), Ok(0));
        assert_eq!(parse_usd_micros_exact("1.25", "USD"), Ok(1_250_000));
        assert_eq!(parse_usd_micros_exact("0.000001", "USD"), Ok(1));
        assert_eq!(parse_usd_micros_exact("12.3", "USD"), Ok(12_300_000));
        assert!(matches!(
            parse_usd_micros_exact("-1", "USD"),
            Err(UsdMicrosParseError::MalformedAmount)
        ));
        assert!(matches!(
            parse_usd_micros_exact("1.0000001", "USD"),
            Err(UsdMicrosParseError::TooManyFractionalDigits)
        ));
        assert!(matches!(
            parse_usd_micros_exact("1", "usd"),
            Err(UsdMicrosParseError::UnsupportedCurrency)
        ));
        assert!(matches!(
            parse_usd_micros_exact("18446744073709.551616", "USD"),
            Err(UsdMicrosParseError::Overflow)
        ));
        assert!(matches!(
            parse_usd_micros_exact("1e3", "USD"),
            Err(UsdMicrosParseError::MalformedAmount)
        ));
    }

    #[test]
    fn binding_hashes_are_domain_separated_and_canonical() {
        let binding = json!({"b": 1, "a": {"z": true, "y": [2, 1]}});
        let canonical = canonical_json(&binding);
        assert_eq!(canonical, r#"{"a":{"y":[2,1],"z":true},"b":1}"#);
        let plan = origin_binding_sha256_for_value(ApprovalOrigin::PlanApproval, &binding).unwrap();
        let acp = origin_binding_sha256_for_value(ApprovalOrigin::AcpPermission, &binding).unwrap();
        let topup = origin_binding_sha256_for_value(ApprovalOrigin::BudgetTopup, &binding).unwrap();
        assert_ne!(plan, acp);
        assert_ne!(plan, topup);
        assert_ne!(acp, topup);
        assert_eq!(plan.len(), 64);
        assert!(origin_binding_sha256_for_value(ApprovalOrigin::ToolGate, &binding).is_none());
        assert_eq!(
            origin_binding_sha256_from_json(ApprovalOrigin::PlanApproval, &canonical).unwrap(),
            Some(plan)
        );
    }

    #[test]
    fn verification_algorithm_and_policy_serialize_stably() {
        assert_eq!(
            serde_json::to_string(&VerificationSnapshotAlgorithm::WcVerifyTreeV1).unwrap(),
            "\"wc-verify-tree-v1\""
        );
        assert_eq!(
            serde_json::to_string(&VerificationIgnoredPolicy::ExcludeBuildCachesOnly).unwrap(),
            "\"exclude_build_caches_only\""
        );
        assert_eq!(
            serde_json::to_string(&VerificationIgnoredPolicy::StrictAllNonGit).unwrap(),
            "\"strict_all_non_git\""
        );
    }

    #[test]
    fn control_plan_spec_rejects_cycles_and_unknown_dependencies() {
        let step = |id: &str, dep: &str| ControlPlanStep {
            step_id: id.to_string(),
            title: id.to_string(),
            instructions: String::new(),
            role: ControlTaskRole::Implementer,
            input_whitelist: vec!["src/**".to_string()],
            depends_on: if dep.is_empty() {
                vec![]
            } else {
                vec![dep.to_string()]
            },
            require_independent_review: false,
            verification_required: true,
            validation_adapter_ids: vec!["pyright".to_string()],
            max_attempts: 1,
        };
        let ok = ControlPlanSpec {
            steps: vec![step("a", ""), step("b", "a")],
            project_bindings: vec![],
            stopping_conditions: ControlPlanStoppingConditions::default(),
        };
        assert!(ok.validate().is_ok());
        let cycle = ControlPlanSpec {
            steps: vec![step("a", "b"), step("b", "a")],
            ..ok.clone()
        };
        assert!(cycle.validate().is_err());
        let unknown = ControlPlanSpec {
            steps: vec![step("a", "missing")],
            ..ok
        };
        assert!(unknown.validate().is_err());
    }

    #[test]
    fn control_plan_spec_rejects_duplicate_bindings_adapters_and_unsafe_paths() {
        let base_step = ControlPlanStep {
            step_id: "a".to_string(),
            title: "Step".to_string(),
            instructions: String::new(),
            role: ControlTaskRole::Implementer,
            input_whitelist: vec!["src/**".to_string()],
            depends_on: vec![],
            require_independent_review: false,
            verification_required: true,
            validation_adapter_ids: vec!["pyright".to_string()],
            max_attempts: 1,
        };
        let base = ControlPlanSpec {
            steps: vec![base_step.clone()],
            project_bindings: vec![ControlPlanProjectBinding {
                project_id: "demo".to_string(),
                policy_epoch: 1,
            }],
            stopping_conditions: ControlPlanStoppingConditions::default(),
        };
        assert!(base.validate().is_ok());
        let duplicate_binding = ControlPlanSpec {
            project_bindings: vec![
                ControlPlanProjectBinding {
                    project_id: "demo".to_string(),
                    policy_epoch: 1,
                },
                ControlPlanProjectBinding {
                    project_id: "demo".to_string(),
                    policy_epoch: 1,
                },
            ],
            ..base.clone()
        };
        assert!(duplicate_binding.validate().is_err());
        let mut duplicate_adapter_step = base_step.clone();
        duplicate_adapter_step
            .validation_adapter_ids
            .push("pyright".to_string());
        let duplicate_adapters = ControlPlanSpec {
            steps: vec![duplicate_adapter_step],
            ..base.clone()
        };
        assert!(duplicate_adapters.validate().is_err());
        for path in [
            "/etc/passwd",
            "C:\\Windows",
            "../escape",
            "src/a:b",
            "src/foo.",
            "src/foo ",
            "src/CON",
            "src/com1.txt",
            "src/a\u{0007}b",
        ] {
            let mut step = base_step.clone();
            step.input_whitelist = vec![path.to_string()];
            let spec = ControlPlanSpec {
                steps: vec![step],
                ..base.clone()
            };
            assert!(
                spec.validate().is_err(),
                "expected unsafe path rejection: {path}"
            );
        }
        let binding = BudgetTopupOriginBinding {
            budget_id: "wc_budget_1".to_string(),
            scope_kind: BudgetScopeKind::Task,
            scope_id: "task".to_string(),
            attempt_id: "attempt".to_string(),
            cap_delta: 5,
            expected_status: BudgetStatus::Exhausted,
            dimension: None,
        };
        let value = serde_json::to_value(&binding).unwrap();
        assert!(value.get("dimension").is_none());
        let mut with_dimension = binding.clone();
        with_dimension.dimension = Some(BudgetCapDimension::MaxToolCalls);
        assert_eq!(
            serde_json::to_value(&with_dimension).unwrap()["dimension"],
            "max_tool_calls"
        );
    }
}
