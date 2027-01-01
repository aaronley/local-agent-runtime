//! Shared security-plane contracts for sandbox policy, secret leases, human
//! approvals, and project data-egress policy.

use std::borrow::Borrow;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::egress_policy::EgressPolicy;

/// Requested OS sandbox mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    Disabled,
    ResourceLimitsOnly,
    RestrictedToken,
    OsSandbox,
}

/// Enforcement level actually achieved by the runner/host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEnforcementLevel {
    None,
    ResourceLimitsOnly,
    RestrictedTokenLowIntegrity,
    WindowsAppContainer,
}

fn default_true() -> bool {
    true
}

fn default_active_process_limit() -> Option<u32> {
    Some(64)
}

fn default_job_memory_bytes() -> Option<u64> {
    Some(4 * 1024 * 1024 * 1024)
}

/// Process-tree resource limits applied to each execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessResourceLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_process_limit: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_memory_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_memory_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_rate_percent: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wall_time_secs: Option<u64>,
    #[serde(default = "default_true")]
    pub restrict_ui: bool,
}

impl Default for ProcessResourceLimits {
    fn default() -> Self {
        Self {
            active_process_limit: default_active_process_limit(),
            process_memory_bytes: None,
            job_memory_bytes: default_job_memory_bytes(),
            cpu_rate_percent: None,
            wall_time_secs: None,
            restrict_ui: true,
        }
    }
}

/// Full sandbox policy requested for a process or task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxPolicy {
    pub mode: SandboxMode,
    pub require_os_sandbox: bool,
    pub resource_limits: ProcessResourceLimits,
    pub writable_roots: Vec<String>,
    pub readonly_roots: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_root: Option<String>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            mode: SandboxMode::Disabled,
            require_os_sandbox: false,
            resource_limits: ProcessResourceLimits::default(),
            writable_roots: Vec::new(),
            readonly_roots: Vec::new(),
            temp_root: None,
        }
    }
}

/// Host capabilities observed by a runner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxCapabilities {
    pub os_sandbox_supported: bool,
    pub restricted_token_supported: bool,
    pub resource_limits_supported: bool,
    pub kernel_deny_all_egress_supported: bool,
    pub kernel_allowlist_egress_supported: bool,
}

/// Environment variables that carry WebCodex's own transport/account
/// credentials. These are never allowlistable, must never be inherited by a
/// child process, and must never be mapped by MCP or ACP `env_from_env`.
pub fn is_webcodex_sensitive_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "WEBCODEX_TOKEN"
            | "WEBCODEX_PAT"
            | "WEBCODEX_AGENT_TOKEN"
            | "WEBCODEX_USER_TOKEN"
            | "AUTHORIZATION"
    )
}

/// Private Desktop-injected MCP credential source namespace. Never inherited by
/// shell, job, plugin, LSP, or ACP children and never allowlistable in
/// `shell.inherit_env_allowlist`; only explicit MCP provider `env_from_env` /
/// `bearer_token_env` / `headers_from_env` source mappings may reference it.
pub fn is_desktop_mcp_private_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    upper.starts_with("WEBCODEX_DESKTOP_MCP_") || upper.starts_with("DESKTOP_MCP_ENV_")
}

/// Environment variables that can carry ambient cloud, AI, registry, or
/// credential secrets. Matched case-insensitively by exact name, prefix, or
/// suffix so every spawn surface scrubs the same taxonomy.
pub fn is_ambient_secret_env_key(key: &str) -> bool {
    if is_webcodex_sensitive_env_key(key) || is_desktop_mcp_private_env_key(key) {
        return true;
    }
    let upper = key.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "OPENAI_",
        "ANTHROPIC_",
        "GEMINI_",
        "AWS_",
        "AZURE_",
        "GCP_",
        "GOOGLE_CLOUD_",
        "CLAUDE_CODE_",
    ];
    if PREFIXES.iter().any(|prefix| upper.starts_with(prefix)) {
        return true;
    }
    const EXACT: &[&str] = &[
        "GOOGLE_API_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "GITHUB_PAT",
        "GH_PAT",
        "GITLAB_TOKEN",
        "NPM_TOKEN",
        "NODE_AUTH_TOKEN",
        "CARGO_REGISTRY_TOKEN",
        "PYPI_API_TOKEN",
        "HF_TOKEN",
        "DOCKER_PASSWORD",
        "SSH_AUTH_SOCK",
        "DATABASE_URL",
    ];
    if EXACT.contains(&upper.as_str()) {
        return true;
    }
    const SUFFIXES: &[&str] = &[
        "_API_KEY",
        "_SECRET_KEY",
        "_CLIENT_SECRET",
        "_ACCESS_TOKEN",
        "_PRIVATE_KEY",
        "_PASSWORD",
        "_AUTH_TOKEN",
        "_CREDENTIAL",
        "_CREDENTIALS",
    ];
    SUFFIXES.iter().any(|suffix| upper.ends_with(suffix))
}

/// Target class bound to a secret lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretLeaseTargetKind {
    McpProvider,
    AcpAgent,
    NativePlugin,
    Task,
}

impl SecretLeaseTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::McpProvider => "mcp_provider",
            Self::AcpAgent => "acp_agent",
            Self::NativePlugin => "native_plugin",
            Self::Task => "task",
        }
    }
}

/// Lease lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretLeaseStatus {
    Active,
    Expired,
    Revoked,
}

/// Opaque lease reference safe to carry over the wire. It never contains
/// secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueSecretLeaseRef {
    pub lease_id: String,
    pub secret_ref: String,
    pub target_kind: SecretLeaseTargetKind,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub expires_at: i64,
    pub binding_digest: String,
}

/// Full metadata-only lease ledger record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretLeaseRecord {
    pub lease_id: String,
    pub secret_ref: String,
    pub target_kind: SecretLeaseTargetKind,
    pub target_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub issued_by: String,
    pub binding_digest: String,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_acked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}

impl SecretLeaseRecord {
    pub fn status_at(&self, now: i64) -> SecretLeaseStatus {
        if self.revoked_at.is_some() {
            SecretLeaseStatus::Revoked
        } else if now >= self.expires_at {
            SecretLeaseStatus::Expired
        } else {
            SecretLeaseStatus::Active
        }
    }

    pub fn opaque_ref(&self) -> OpaqueSecretLeaseRef {
        OpaqueSecretLeaseRef {
            lease_id: self.lease_id.clone(),
            secret_ref: self.secret_ref.clone(),
            target_kind: self.target_kind,
            target_id: self.target_id.clone(),
            project: self.project.clone(),
            expires_at: self.expires_at,
            binding_digest: self.binding_digest.clone(),
        }
    }
}

/// Canonical SHA-256 binding digest for a secret lease.
pub fn compute_secret_lease_binding_digest(
    secret_ref: &str,
    target_kind: impl Borrow<SecretLeaseTargetKind>,
    target_id: &str,
    project: Option<&str>,
) -> String {
    let target_kind = *target_kind.borrow();
    let mut hasher = Sha256::new();
    hasher.update(b"webcodex-secret-lease-v1\0");
    hasher.update(secret_ref.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_kind.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(target_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(project.unwrap_or("").as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Validate a secret vault reference.
pub fn is_valid_secret_ref(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 || value.contains("..") {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'-'))
}

fn is_valid_prefixed_id(value: &str, prefix: &str) -> bool {
    let Some(suffix) = value.strip_prefix(prefix) else {
        return false;
    };
    let len = suffix.len();
    (8..=64).contains(&len)
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Validate an opaque lease identifier.
pub fn is_valid_lease_id(value: &str) -> bool {
    is_valid_prefixed_id(value, "wc_lease_")
}

/// Validate a human-approval identifier.
pub fn is_valid_approval_id(value: &str) -> bool {
    is_valid_prefixed_id(value, "wc_appr_")
}

/// Security profile selected by the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityProfile {
    #[default]
    Standard,
    Guarded,
}

/// Human approval gate mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanApprovalGateMode {
    #[default]
    Off,
    HighRisk,
    AllConsequential,
}

/// Risk classes that can require human approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighRiskClass {
    ProtectedPathWrite,
    DestructiveMutation,
    ReleaseOrExternalPush,
    ExternalAccountWrite,
    SensitiveDataAccess,
    NetworkOrCredentialExpansion,
    SecurityPolicyMutation,
}

impl HighRiskClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedPathWrite => "protected_path_write",
            Self::DestructiveMutation => "destructive_mutation",
            Self::ReleaseOrExternalPush => "release_or_external_push",
            Self::ExternalAccountWrite => "external_account_write",
            Self::SensitiveDataAccess => "sensitive_data_access",
            Self::NetworkOrCredentialExpansion => "network_or_credential_expansion",
            Self::SecurityPolicyMutation => "security_policy_mutation",
        }
    }
}

/// Lifecycle state of a one-shot approval record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Consumed,
    Revoked,
}

/// Durable human-approval ledger record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanApprovalRecord {
    pub approval_id: String,
    pub status: ApprovalStatus,
    pub requester_principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub tool_name: String,
    pub risk_class: HighRiskClass,
    pub action_summary: String,
    pub execution_binding_hash: String,
    pub policy_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_principal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_peer_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_reason: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_outcome: Option<String>,
}

fn canonicalize_value(value: &serde_json::Value, top_level: bool) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let mut entries = object
                .iter()
                .filter(|(key, value)| {
                    !(top_level
                        && (matches!(
                            key.as_str(),
                            "_wc"
                                | "approval_id"
                                | "session_id"
                                | "sync_wait_secs"
                                | "return_timing"
                        ) || value.is_null()))
                })
                .map(|(key, value)| (key.clone(), canonicalize_value(value, false)))
                .collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(&right.0));
            let mut sorted = serde_json::Map::new();
            for (key, value) in entries {
                sorted.insert(key, value);
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| canonicalize_value(item, false))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Canonicalize business tool arguments before hashing an approval binding.
pub fn canonicalize_approval_args(value: impl Borrow<serde_json::Value>) -> serde_json::Value {
    canonicalize_value(value.borrow(), true)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Compute the canonical execution binding hash for a human approval.
pub fn compute_execution_binding_hash(
    tool_name: &str,
    canonical_project_id: &str,
    business_args: impl Borrow<serde_json::Value>,
    requester_principal: &str,
    policy_epoch: u64,
) -> String {
    let canonical = canonicalize_approval_args(business_args.borrow());
    let canonical_json = serde_json::to_string(&canonical).unwrap_or_default();
    let canonical_args_sha256 = sha256_hex(canonical_json.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(b"webcodex-approval-v2\0");
    // Length-prefix every field so embedded NUL bytes (or any other delimiter)
    // can never make two distinct binding tuples collide.
    for field in [
        tool_name.as_bytes(),
        canonical_project_id.as_bytes(),
        canonical_args_sha256.as_bytes(),
        requester_principal.as_bytes(),
        policy_epoch.to_string().as_bytes(),
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    if tool_name.contains('\0')
        || canonical_project_id.contains('\0')
        || requester_principal.contains('\0')
    {
        // Domain-separate NUL-bearing fields explicitly as well: the framing
        // above is already collision-free, this keeps the marker deterministic.
        hasher.update(b"\0nul-field\0");
    }
    format!("{:x}", hasher.finalize())
}

/// Sensitivity classification for data egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClassification {
    Public,
    Internal,
    Confidential,
    RestrictedSecret,
}

/// Action to take when a secret span is detected in outbound data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretDetectionAction {
    Redact,
    Block,
}

fn default_max_outbound_bytes_per_response() -> usize {
    512 * 1024
}

fn default_max_bulk_export_files_per_call() -> usize {
    50
}

fn default_max_bulk_export_bytes_per_window() -> usize {
    2 * 1024 * 1024
}

/// Per-project outbound data governance policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectEgressPolicy {
    pub max_classification: DataClassification,
    pub on_secret_detected: SecretDetectionAction,
    pub max_outbound_bytes_per_response: usize,
    pub max_bulk_export_files_per_call: usize,
    pub max_bulk_export_bytes_per_window: usize,
    pub allowed_model_providers: Vec<String>,
    pub block_bulk_workspace_export: bool,
}

impl Default for ProjectEgressPolicy {
    fn default() -> Self {
        Self {
            max_classification: DataClassification::Confidential,
            on_secret_detected: SecretDetectionAction::Redact,
            max_outbound_bytes_per_response: default_max_outbound_bytes_per_response(),
            max_bulk_export_files_per_call: default_max_bulk_export_files_per_call(),
            max_bulk_export_bytes_per_window: default_max_bulk_export_bytes_per_window(),
            allowed_model_providers: Vec::new(),
            block_bulk_workspace_export: true,
        }
    }
}

/// Outcome recorded for one data-egress decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressAuditAction {
    Allowed,
    Redacted,
    Blocked,
}

/// Bounded audit record for one outbound data decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAuditRecord {
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub tool_name: String,
    pub transport: String,
    pub target_provider: String,
    pub classification: DataClassification,
    pub bytes_scanned: usize,
    pub bytes_emitted: usize,
    pub secrets_detected_count: usize,
    pub rule_ids: Vec<String>,
    pub action_taken: EgressAuditAction,
    pub created_at: i64,
}

/// Combined security policy for one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectSecurityPolicy {
    pub egress_policy: EgressPolicy,
    pub data_egress_policy: ProjectEgressPolicy,
    pub protected_dirs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_override: Option<SandboxMode>,
    pub policy_epoch: u64,
}

impl Default for ProjectSecurityPolicy {
    fn default() -> Self {
        Self {
            egress_policy: EgressPolicy::default(),
            data_egress_policy: ProjectEgressPolicy::default(),
            protected_dirs: Vec::new(),
            sandbox_override: None,
            policy_epoch: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_limit_defaults_are_bounded() {
        let limits = ProcessResourceLimits::default();
        assert_eq!(limits.active_process_limit, Some(64));
        assert_eq!(limits.job_memory_bytes, Some(4 * 1024 * 1024 * 1024));
        assert!(limits.restrict_ui);
        assert_eq!(limits.process_memory_bytes, None);
    }

    #[test]
    fn validates_opaque_identifiers() {
        assert!(is_valid_secret_ref("provider-main.key"));
        assert!(!is_valid_secret_ref(""));
        assert!(!is_valid_secret_ref("a..b"));
        assert!(!is_valid_secret_ref("has space"));
        assert!(is_valid_lease_id("wc_lease_abcdefgh"));
        assert!(!is_valid_lease_id("wc_lease_short"));
        assert!(is_valid_approval_id("wc_appr_abcdefgh"));
        assert!(!is_valid_approval_id("wc_appr_short"));
    }

    #[test]
    fn lease_binding_digest_is_deterministic_and_project_bound() {
        let first = compute_secret_lease_binding_digest(
            "provider-main",
            SecretLeaseTargetKind::McpProvider,
            "target-a",
            Some("project-a"),
        );
        let second = compute_secret_lease_binding_digest(
            "provider-main",
            SecretLeaseTargetKind::McpProvider,
            "target-a",
            Some("project-a"),
        );
        let other = compute_secret_lease_binding_digest(
            "provider-main",
            SecretLeaseTargetKind::McpProvider,
            "target-a",
            Some("project-b"),
        );
        assert_eq!(first.len(), 64);
        assert_eq!(first, second);
        assert_ne!(first, other);
    }

    #[test]
    fn approval_canonicalization_strips_control_fields_and_sorts_keys() {
        let raw = serde_json::json!({
            "command": "cargo test",
            "_wc": {"approval_id": "wc_appr_abcdefgh"},
            "approval_id": "wc_appr_abcdefgh",
            "session_id": "session-1",
            "sync_wait_secs": 5,
            "return_timing": "wait",
            "optional": null,
            "nested": {"b": 1, "a": null}
        });
        let canonical = canonicalize_approval_args(&raw);
        assert_eq!(
            canonical,
            serde_json::json!({
                "command": "cargo test",
                "nested": {"a": null, "b": 1}
            })
        );
        let hash =
            compute_execution_binding_hash("run_shell", "project-a", &raw, "agent:user-1", 3);
        let mut without_optional = raw.clone();
        let object = without_optional.as_object_mut().unwrap();
        object.remove("optional");
        assert_eq!(
            hash,
            compute_execution_binding_hash(
                "run_shell",
                "project-a",
                &without_optional,
                "agent:user-1",
                3,
            )
        );
        let changed_epoch =
            compute_execution_binding_hash("run_shell", "project-a", &raw, "agent:user-1", 4);
        assert_ne!(hash, changed_epoch);
    }

    #[test]
    fn approval_binding_hash_has_no_nul_delimiter_collisions() {
        let args = serde_json::json!({"command": "echo ok"});
        let left = compute_execution_binding_hash("a\0b", "c", &args, "agent:user-1", 1);
        let right = compute_execution_binding_hash("a", "b\0c", &args, "agent:user-1", 1);
        assert_ne!(left, right);
        let requester_left =
            compute_execution_binding_hash("run_shell", "p", &args, "agent:a\0b", 1);
        let requester_right = compute_execution_binding_hash("run_shell", "p", &args, "agent:a", 1);
        assert_ne!(requester_left, requester_right);
    }

    #[test]
    fn env_secret_taxonomy_is_canonical_and_case_insensitive() {
        for key in [
            "WEBCODEX_TOKEN",
            "webcodex_pat",
            "WEBCODEX_AGENT_TOKEN",
            "WEBCODEX_USER_TOKEN",
            "Authorization",
        ] {
            assert!(is_webcodex_sensitive_env_key(key), "{key}");
            assert!(is_ambient_secret_env_key(key), "{key}");
        }
        for key in ["WEBCODEX_DESKTOP_MCP_BEARER", "desktop_mcp_env_secret"] {
            assert!(!is_webcodex_sensitive_env_key(key), "{key}");
            assert!(is_desktop_mcp_private_env_key(key), "{key}");
            assert!(is_ambient_secret_env_key(key), "{key}");
        }
        for key in [
            "OPENAI_API_KEY",
            "ANTHROPIC_BASE",
            "GEMINI_KEY",
            "AWS_BEARER_TOKEN_BEDROCK",
            "AZURE_OPENAI_KEY",
            "GCP_PROJECT",
            "GOOGLE_CLOUD_PROJECT",
            "CLAUDE_CODE_OAUTH",
            "GOOGLE_API_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "GITHUB_PAT",
            "GH_PAT",
            "GITLAB_TOKEN",
            "NPM_TOKEN",
            "NODE_AUTH_TOKEN",
            "CARGO_REGISTRY_TOKEN",
            "PYPI_API_TOKEN",
            "HF_TOKEN",
            "DOCKER_PASSWORD",
            "SSH_AUTH_SOCK",
            "DATABASE_URL",
            "STRIPE_SECRET_KEY",
            "MY_CLIENT_SECRET",
            "SOME_ACCESS_TOKEN",
            "TLS_PRIVATE_KEY",
            "DB_PASSWORD",
            "CUSTOM_AUTH_TOKEN",
            "SOME_CREDENTIAL",
            "AWS_CREDENTIALS",
        ] {
            assert!(is_ambient_secret_env_key(key), "{key}");
            assert!(!is_webcodex_sensitive_env_key(key), "{key}");
        }
        for key in [
            "PATH",
            "HOME",
            "USERPROFILE",
            "WEBCODEX_DATA_DIR",
            "CARGO_HOME",
        ] {
            assert!(!is_ambient_secret_env_key(key), "{key}");
            assert!(!is_webcodex_sensitive_env_key(key), "{key}");
        }
    }

    #[test]
    fn data_egress_defaults_are_bounded_and_redacting() {
        let policy = ProjectEgressPolicy::default();
        assert_eq!(policy.max_classification, DataClassification::Confidential);
        assert_eq!(policy.on_secret_detected, SecretDetectionAction::Redact);
        assert_eq!(policy.max_outbound_bytes_per_response, 512 * 1024);
        assert_eq!(policy.max_bulk_export_files_per_call, 50);
        assert_eq!(policy.max_bulk_export_bytes_per_window, 2 * 1024 * 1024);
        assert!(policy.allowed_model_providers.is_empty());
        assert!(policy.block_bulk_workspace_export);
        assert!(DataClassification::Public < DataClassification::RestrictedSecret);
    }
}
