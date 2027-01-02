//! Durable one-shot human approval ledger.

use crate::{Database, StoreDomain};
use anyhow::{ensure, Context};
use rusqlite::{params, OptionalExtension, Row, Transaction};
use serde::Serialize;
use webcodex_core::control_plane::{
    canonical_json, origin_binding_sha256_from_json, AcpPermissionOriginBinding, ApprovalOrigin,
    BudgetStatus, BudgetTopupOriginBinding, PlanApprovalOriginBinding,
};
use webcodex_core::security_plane::{
    is_valid_approval_id, ApprovalStatus, HighRiskClass, HumanApprovalRecord,
};
use webcodex_core::sensitive_text::redact_sensitive_content;

pub const DEFAULT_APPROVAL_TTL_SECS: i64 = 900;
pub const MAX_APPROVAL_TTL_SECS: i64 = 86_400;
pub const MAX_ACTION_SUMMARY_BYTES: usize = 256;
pub const APPROVAL_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
pub const MAX_APPROVAL_LIST_LIMIT: usize = 200;
pub const LOCAL_OPERATOR_SESSION_KIND: &str = "local_operator_session";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPendingApproval {
    pub requester_principal: String,
    pub project: Option<String>,
    pub tool_name: String,
    pub risk_class: HighRiskClass,
    pub action_summary: String,
    pub execution_binding_hash: String,
    pub policy_epoch: u64,
    pub workflow_session_id: Option<String>,
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOriginApproval {
    pub requester_principal: String,
    pub project: Option<String>,
    pub tool_name: String,
    pub risk_class: HighRiskClass,
    pub action_summary: String,
    pub execution_binding_hash: String,
    pub policy_epoch: u64,
    pub workflow_session_id: Option<String>,
    pub agent_task_id: Option<String>,
    pub agent_task_attempt_id: Option<String>,
    pub control_plan_id: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredApprovalRecord {
    pub record: HumanApprovalRecord,
    pub agent_task_id: Option<String>,
    pub agent_task_attempt_id: Option<String>,
    pub control_plan_id: Option<String>,
    pub approval_origin: ApprovalOrigin,
    pub origin_binding_json: Option<String>,
    pub origin_binding_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalStoreError {
    InvalidApprovalId,
    InvalidStatus,
    NotFound,
    NotPending,
    Expired,
    InvalidTransition,
    OperatorAuthorityRequired,
    OriginBindingMismatch,
    OriginMismatch,
    OriginTransitionRejected,
}

impl ApprovalStoreError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidApprovalId => "invalid_approval_id",
            Self::InvalidStatus => "invalid_approval_status",
            Self::NotFound => "approval_not_found",
            Self::NotPending => "approval_not_pending",
            Self::Expired => "approval_expired",
            Self::InvalidTransition => "approval_invalid_transition",
            Self::OperatorAuthorityRequired => "approval_operator_authority_required",
            Self::OriginBindingMismatch => "approval_origin_binding_mismatch",
            Self::OriginMismatch => "approval_origin_mismatch",
            Self::OriginTransitionRejected => "approval_origin_transition_rejected",
        }
    }
}

impl std::fmt::Display for ApprovalStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for ApprovalStoreError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalConsumeError {
    NotFound,
    NotApproved,
    AlreadyConsumed,
    Expired,
    BindingMismatch,
    PrincipalMismatch,
    OutcomeMutationRejected,
    OriginBindingMismatch,
    OriginNotToolGate,
}

impl ApprovalConsumeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "approval_not_found",
            Self::NotApproved => "approval_not_approved",
            Self::AlreadyConsumed => "approval_already_consumed",
            Self::Expired => "approval_expired",
            Self::BindingMismatch => "approval_binding_mismatch",
            Self::PrincipalMismatch => "approval_principal_mismatch",
            Self::OutcomeMutationRejected => "approval_outcome_rejected",
            Self::OriginBindingMismatch => "approval_origin_binding_mismatch",
            Self::OriginNotToolGate => "approval_origin_not_tool_gate",
        }
    }
}

impl std::fmt::Display for ApprovalConsumeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl std::error::Error for ApprovalConsumeError {}

pub fn bound_redacted_action_summary(raw: &str) -> String {
    let redacted = redact_sensitive_content(raw).text;
    let mut out = String::new();
    for ch in redacted.chars() {
        if out.len() + ch.len_utf8() > MAX_ACTION_SUMMARY_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

fn parse_status(value: &str) -> anyhow::Result<ApprovalStatus> {
    match value {
        "pending" => Ok(ApprovalStatus::Pending),
        "approved" => Ok(ApprovalStatus::Approved),
        "denied" => Ok(ApprovalStatus::Denied),
        "expired" => Ok(ApprovalStatus::Expired),
        "consumed" => Ok(ApprovalStatus::Consumed),
        "revoked" => Ok(ApprovalStatus::Revoked),
        other => anyhow::bail!("unknown approval status: {other}"),
    }
}

fn status_as_str(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Approved => "approved",
        ApprovalStatus::Denied => "denied",
        ApprovalStatus::Expired => "expired",
        ApprovalStatus::Consumed => "consumed",
        ApprovalStatus::Revoked => "revoked",
    }
}

fn parse_risk_class(value: &str) -> anyhow::Result<HighRiskClass> {
    match value {
        "protected_path_write" => Ok(HighRiskClass::ProtectedPathWrite),
        "destructive_mutation" => Ok(HighRiskClass::DestructiveMutation),
        "release_or_external_push" => Ok(HighRiskClass::ReleaseOrExternalPush),
        "external_account_write" => Ok(HighRiskClass::ExternalAccountWrite),
        "sensitive_data_access" => Ok(HighRiskClass::SensitiveDataAccess),
        "network_or_credential_expansion" => Ok(HighRiskClass::NetworkOrCredentialExpansion),
        "security_policy_mutation" => Ok(HighRiskClass::SecurityPolicyMutation),
        other => anyhow::bail!("unknown approval risk class: {other}"),
    }
}

fn map_row(row: &Row<'_>) -> rusqlite::Result<HumanApprovalRecord> {
    let status_raw: String = row.get(1)?;
    let risk_raw: String = row.get(5)?;
    let status = parse_status(&status_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            1,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        )
    })?;
    let risk_class = parse_risk_class(&risk_raw).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                error.to_string(),
            )),
        )
    })?;
    let policy_epoch: i64 = row.get(8)?;
    Ok(HumanApprovalRecord {
        approval_id: row.get(0)?,
        status,
        requester_principal: row.get(2)?,
        project: row.get(3)?,
        tool_name: row.get(4)?,
        risk_class,
        action_summary: row.get(6)?,
        execution_binding_hash: row.get(7)?,
        policy_epoch: policy_epoch.max(0) as u64,
        workflow_session_id: row.get(9)?,
        approver_principal: row.get(10)?,
        approver_kind: row.get(11)?,
        approver_channel: row.get(12)?,
        approver_peer_ip: row.get(13)?,
        decision_reason: row.get(14)?,
        created_at: row.get(15)?,
        expires_at: row.get(16)?,
        decided_at: row.get(17)?,
        consumed_at: row.get(18)?,
        execution_outcome: row.get(19)?,
    })
}

fn map_stored_row(row: &Row<'_>) -> rusqlite::Result<StoredApprovalRecord> {
    let record = map_row(row)?;
    let origin_raw: String = row.get(23)?;
    let approval_origin = ApprovalOrigin::parse(&origin_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            23,
            rusqlite::types::Type::Text,
            format!("unsupported approval origin: {origin_raw}").into(),
        )
    })?;
    Ok(StoredApprovalRecord {
        record,
        agent_task_id: row.get(20)?,
        agent_task_attempt_id: row.get(21)?,
        control_plan_id: row.get(22)?,
        approval_origin,
        origin_binding_json: row.get(24)?,
        origin_binding_sha256: row.get(25)?,
    })
}

const SELECT_COLUMNS: &str = "approval_id, status, requester_principal, project, tool_name, \
    risk_class, action_summary, execution_binding_hash, policy_epoch, workflow_session_id, \
    approver_principal, approver_kind, approver_channel, approver_peer_ip, decision_reason, \
    created_at, expires_at, decided_at, consumed_at, execution_outcome, \
    agent_task_id, agent_task_attempt_id, control_plan_id, approval_origin, \
    origin_binding_json, origin_binding_sha256";

fn load_stored_approval(
    conn: &rusqlite::Connection,
    approval_id: &str,
) -> anyhow::Result<Option<StoredApprovalRecord>> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
    Ok(conn
        .query_row(&sql, params![approval_id], map_stored_row)
        .optional()?)
}

fn require_local_operator_session(approver_kind: &str) -> Result<(), ApprovalStoreError> {
    if approver_kind.trim() == LOCAL_OPERATOR_SESSION_KIND {
        Ok(())
    } else {
        Err(ApprovalStoreError::OperatorAuthorityRequired)
    }
}

fn verify_stored_origin_binding(stored: &StoredApprovalRecord) -> Result<(), ApprovalStoreError> {
    match stored.approval_origin {
        ApprovalOrigin::ToolGate => {
            if stored.origin_binding_json.is_some() || stored.origin_binding_sha256.is_some() {
                Err(ApprovalStoreError::OriginBindingMismatch)
            } else {
                Ok(())
            }
        }
        origin => {
            let Some(json) = stored.origin_binding_json.as_deref() else {
                return Err(ApprovalStoreError::OriginBindingMismatch);
            };
            let Some(sha256) = stored.origin_binding_sha256.as_deref() else {
                return Err(ApprovalStoreError::OriginBindingMismatch);
            };
            if sha256.len() != 64 {
                return Err(ApprovalStoreError::OriginBindingMismatch);
            }
            match origin_binding_sha256_from_json(origin, json) {
                Ok(Some(recomputed)) if recomputed == sha256 => Ok(()),
                _ => Err(ApprovalStoreError::OriginBindingMismatch),
            }
        }
    }
}

fn serialize_origin_binding<T: Serialize>(
    origin: ApprovalOrigin,
    binding: &T,
) -> anyhow::Result<(String, String)> {
    let value = serde_json::to_value(binding)?;
    let canonical = canonical_json(&value);
    if canonical.len() > 4096 {
        anyhow::bail!("approval_origin_binding_too_large");
    }
    let sha256 = origin_binding_sha256_from_json(origin, &canonical)?
        .ok_or_else(|| anyhow::anyhow!("approval_origin_binding_unsupported"))?;
    Ok((canonical, sha256))
}

fn handle_existing_pending_approval_in_tx(
    transaction: &Transaction<'_>,
    approval_id: &str,
    now: i64,
) -> anyhow::Result<()> {
    let Some(existing) = load_stored_approval(transaction, approval_id)? else {
        anyhow::bail!("pending_approval_missing");
    };
    if existing.record.status != ApprovalStatus::Pending {
        return Ok(());
    }
    if existing.record.expires_at > now {
        anyhow::bail!("pending_approval_exists");
    }
    verify_stored_origin_binding(&existing)
        .map_err(|error| anyhow::anyhow!("pending_approval_binding_invalid: {error:?}"))?;
    let now_ms = now.saturating_mul(1000);
    match existing.approval_origin {
        ApprovalOrigin::PlanApproval => {
            let binding = parse_plan_binding(&existing)
                .map_err(|error| anyhow::anyhow!("pending_approval_binding_invalid: {error:?}"))?;
            Database::clear_control_plan_pending_approval_in_tx(
                transaction,
                &binding.plan_id,
                Some(approval_id),
                now_ms,
            )
            .map_err(|error| anyhow::anyhow!("pending_approval_expiry_rejected: {error:?}"))?;
        }
        ApprovalOrigin::BudgetTopup => {
            let binding = parse_budget_binding(&existing)
                .map_err(|error| anyhow::anyhow!("pending_approval_binding_invalid: {error:?}"))?;
            transaction.execute(
                "UPDATE wc_task_budgets
                 SET pending_topup_approval_id = NULL,
                     updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
                 WHERE budget_id = ?1 AND pending_topup_approval_id = ?2",
                params![binding.budget_id, approval_id, now_ms],
            )?;
        }
        ApprovalOrigin::ToolGate | ApprovalOrigin::AcpPermission => {}
    }
    transaction.execute(
        "UPDATE human_approvals SET status = 'expired'
         WHERE approval_id = ?1 AND status = 'pending'",
        params![approval_id],
    )?;
    Ok(())
}

fn validate_new_origin_input(input: &NewOriginApproval, now: i64) -> anyhow::Result<()> {
    ensure!(
        !input.requester_principal.trim().is_empty()
            && !input.tool_name.trim().is_empty()
            && !input.execution_binding_hash.trim().is_empty(),
        "approval request identity must be complete"
    );
    let ttl = input
        .expires_at
        .checked_sub(now)
        .ok_or_else(|| anyhow::anyhow!("approval expiry overflow"))?;
    ensure!(
        (1..=MAX_APPROVAL_TTL_SECS).contains(&ttl),
        "approval ttl out of bounds"
    );
    Ok(())
}

fn insert_origin_approval_row(
    transaction: &Transaction<'_>,
    input: &NewOriginApproval,
    origin: ApprovalOrigin,
    control_plan_id: Option<String>,
    origin_binding_json: &str,
    origin_binding_sha256: &str,
    now: i64,
) -> anyhow::Result<String> {
    let approval_id = format!("wc_appr_{}", uuid::Uuid::new_v4().simple());
    debug_assert!(is_valid_approval_id(&approval_id));
    let project = input
        .project
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let summary = bound_redacted_action_summary(&input.action_summary);
    transaction.execute(
        "INSERT INTO human_approvals (
            approval_id, status, requester_principal, project, tool_name, risk_class,
            action_summary, execution_binding_hash, policy_epoch, workflow_session_id,
            created_at, expires_at, agent_task_id, agent_task_attempt_id, control_plan_id,
            approval_origin, origin_binding_json, origin_binding_sha256
         ) VALUES (?1, 'pending', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                   ?15, ?16, ?17)",
        params![
            approval_id,
            input.requester_principal.trim(),
            project,
            input.tool_name.trim(),
            input.risk_class.as_str(),
            summary,
            input.execution_binding_hash,
            input.policy_epoch as i64,
            input.workflow_session_id,
            now,
            input.expires_at,
            input.agent_task_id,
            input.agent_task_attempt_id,
            control_plan_id,
            origin.as_str(),
            origin_binding_json,
            origin_binding_sha256,
        ],
    )?;
    Ok(approval_id)
}

fn parse_plan_binding(
    stored: &StoredApprovalRecord,
) -> Result<PlanApprovalOriginBinding, ApprovalStoreError> {
    let json = stored
        .origin_binding_json
        .as_deref()
        .ok_or(ApprovalStoreError::OriginBindingMismatch)?;
    let binding: PlanApprovalOriginBinding =
        serde_json::from_str(json).map_err(|_| ApprovalStoreError::OriginBindingMismatch)?;
    if stored.control_plan_id.as_deref() != Some(binding.plan_id.as_str()) {
        return Err(ApprovalStoreError::OriginBindingMismatch);
    }
    Ok(binding)
}

fn parse_acp_binding(
    stored: &StoredApprovalRecord,
) -> Result<AcpPermissionOriginBinding, ApprovalStoreError> {
    let json = stored
        .origin_binding_json
        .as_deref()
        .ok_or(ApprovalStoreError::OriginBindingMismatch)?;
    serde_json::from_str(json).map_err(|_| ApprovalStoreError::OriginBindingMismatch)
}

fn parse_budget_binding(
    stored: &StoredApprovalRecord,
) -> Result<BudgetTopupOriginBinding, ApprovalStoreError> {
    let json = stored
        .origin_binding_json
        .as_deref()
        .ok_or(ApprovalStoreError::OriginBindingMismatch)?;
    serde_json::from_str(json).map_err(|_| ApprovalStoreError::OriginBindingMismatch)
}

fn origin_side_effect_on_approve(
    transaction: &Transaction<'_>,
    stored: &StoredApprovalRecord,
    approval_id: &str,
    now: i64,
) -> Result<(), ApprovalStoreError> {
    let now_ms = now.saturating_mul(1000);
    match stored.approval_origin {
        ApprovalOrigin::ToolGate => Ok(()),
        ApprovalOrigin::PlanApproval => {
            let binding = parse_plan_binding(stored)?;
            Database::approve_control_plan_in_tx(
                transaction,
                &binding.plan_id,
                Some(&binding),
                now_ms,
            )
            .map(|_| ())
            .map_err(|_| ApprovalStoreError::OriginTransitionRejected)
        }
        ApprovalOrigin::AcpPermission => {
            let binding = parse_acp_binding(stored)?;
            if binding
                .option_id
                .trim()
                .eq_ignore_ascii_case("allow_always")
            {
                return Err(ApprovalStoreError::OriginTransitionRejected);
            }
            Ok(())
        }
        ApprovalOrigin::BudgetTopup => {
            let binding = parse_budget_binding(stored)?;
            crate::task_budgets::apply_budget_topup_in_tx(
                transaction,
                approval_id,
                &binding,
                now_ms,
            )
            .map(|_| ())
            .map_err(|_| ApprovalStoreError::OriginTransitionRejected)
        }
    }
}

fn origin_side_effect_on_rejection(
    transaction: &Transaction<'_>,
    stored: &StoredApprovalRecord,
    approval_id: &str,
    revoke: bool,
    now: i64,
) -> Result<(), ApprovalStoreError> {
    let now_ms = now.saturating_mul(1000);
    match stored.approval_origin {
        ApprovalOrigin::ToolGate | ApprovalOrigin::AcpPermission => Ok(()),
        ApprovalOrigin::PlanApproval => {
            let binding = parse_plan_binding(stored)?;
            if revoke {
                Database::cancel_control_plan_in_tx(
                    transaction,
                    &binding.plan_id,
                    approval_id,
                    "approval_revoked",
                    now_ms,
                )
                .map_err(|_| ApprovalStoreError::OriginTransitionRejected)?;
            }
            Database::clear_control_plan_pending_approval_in_tx(
                transaction,
                &binding.plan_id,
                Some(approval_id),
                now_ms,
            )
            .map_err(|_| ApprovalStoreError::OriginTransitionRejected)
        }
        ApprovalOrigin::BudgetTopup => {
            let binding = parse_budget_binding(stored)?;
            crate::task_budgets::reject_budget_topup_in_tx(
                transaction,
                approval_id,
                &binding,
                now_ms,
            )
            .map_err(|_| ApprovalStoreError::OriginTransitionRejected)
        }
    }
}

enum InternalDecision {
    Success(StoredApprovalRecord),
    BusinessError(ApprovalStoreError),
    CommittedError(ApprovalStoreError),
}

fn decide_approval_in_tx(
    transaction: &Transaction<'_>,
    approval_id: &str,
    approve: bool,
    approver_principal: &str,
    approver_kind: &str,
    approver_channel: &str,
    approver_peer_ip: Option<&str>,
    reason: Option<&str>,
    now: i64,
    expected_origin: Option<ApprovalOrigin>,
) -> anyhow::Result<InternalDecision> {
    let Some(stored) = load_stored_approval(transaction, approval_id)? else {
        return Ok(InternalDecision::BusinessError(
            ApprovalStoreError::NotFound,
        ));
    };
    if let Some(expected) = expected_origin {
        if stored.approval_origin != expected {
            return Ok(InternalDecision::BusinessError(
                ApprovalStoreError::OriginMismatch,
            ));
        }
    }
    if let Err(error) = verify_stored_origin_binding(&stored) {
        return Ok(InternalDecision::BusinessError(error));
    }
    if stored.record.status != ApprovalStatus::Pending {
        return Ok(InternalDecision::BusinessError(
            ApprovalStoreError::NotPending,
        ));
    }
    if stored.record.expires_at <= now {
        if let Err(error) =
            origin_side_effect_on_rejection(transaction, &stored, approval_id, false, now)
        {
            return Ok(InternalDecision::BusinessError(error));
        }
        transaction.execute(
            "UPDATE human_approvals SET status = 'expired'
             WHERE approval_id = ?1 AND status = 'pending'",
            params![approval_id],
        )?;
        return Ok(InternalDecision::CommittedError(
            ApprovalStoreError::Expired,
        ));
    }
    if approve {
        if let Err(error) = origin_side_effect_on_approve(transaction, &stored, approval_id, now) {
            return Ok(InternalDecision::BusinessError(error));
        }
        let (next_status, consume) = if stored.approval_origin == ApprovalOrigin::ToolGate {
            (ApprovalStatus::Approved, false)
        } else {
            (ApprovalStatus::Consumed, true)
        };
        let changed = transaction.execute(
            "UPDATE human_approvals SET status = ?2, approver_principal = ?3, approver_kind = ?4,
                approver_channel = ?5, approver_peer_ip = ?6, decision_reason = ?7,
                decided_at = ?8,
                consumed_at = CASE WHEN ?9 = 1 THEN ?8 ELSE consumed_at END
             WHERE approval_id = ?1 AND status = 'pending'",
            params![
                approval_id,
                status_as_str(next_status),
                approver_principal.trim(),
                approver_kind.trim(),
                approver_channel.trim(),
                approver_peer_ip,
                reason,
                now,
                if consume { 1i64 } else { 0i64 },
            ],
        )?;
        if changed != 1 {
            return Ok(InternalDecision::BusinessError(
                ApprovalStoreError::NotPending,
            ));
        }
        let updated = load_stored_approval(transaction, approval_id)?
            .ok_or_else(|| anyhow::anyhow!("approval disappeared after decision"))?;
        Ok(InternalDecision::Success(updated))
    } else {
        if let Err(error) =
            origin_side_effect_on_rejection(transaction, &stored, approval_id, false, now)
        {
            return Ok(InternalDecision::BusinessError(error));
        }
        let changed = transaction.execute(
            "UPDATE human_approvals SET status = 'denied', approver_principal = ?2,
                approver_kind = ?3, approver_channel = ?4, approver_peer_ip = ?5,
                decision_reason = ?6, decided_at = ?7
             WHERE approval_id = ?1 AND status = 'pending'",
            params![
                approval_id,
                approver_principal.trim(),
                approver_kind.trim(),
                approver_channel.trim(),
                approver_peer_ip,
                reason,
                now,
            ],
        )?;
        if changed != 1 {
            return Ok(InternalDecision::BusinessError(
                ApprovalStoreError::NotPending,
            ));
        }
        let updated = load_stored_approval(transaction, approval_id)?
            .ok_or_else(|| anyhow::anyhow!("approval disappeared after decision"))?;
        Ok(InternalDecision::Success(updated))
    }
}

impl Database {
    pub fn create_or_reuse_pending_approval(
        &self,
        input: &NewPendingApproval,
        now: i64,
    ) -> anyhow::Result<HumanApprovalRecord> {
        ensure!(
            !input.requester_principal.trim().is_empty(),
            "requester_principal must not be empty"
        );
        ensure!(
            !input.tool_name.trim().is_empty(),
            "tool_name must not be empty"
        );
        ensure!(
            !input.execution_binding_hash.trim().is_empty(),
            "execution_binding_hash must not be empty"
        );
        let ttl = input.ttl_secs.unwrap_or(DEFAULT_APPROVAL_TTL_SECS);
        ensure!(
            (1..=MAX_APPROVAL_TTL_SECS).contains(&ttl),
            "approval ttl out of bounds"
        );
        let project = input
            .project
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let summary = bound_redacted_action_summary(&input.action_summary);
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT approval_id FROM human_approvals
                 WHERE status = 'pending' AND requester_principal = ?1
                   AND tool_name = ?2
                   AND COALESCE(project, '') = COALESCE(?3, '')
                   AND execution_binding_hash = ?4
                   AND policy_epoch = ?5
                   AND approval_origin = 'tool_gate'
                   AND expires_at > ?6
                 ORDER BY created_at DESC LIMIT 1",
                params![
                    input.requester_principal,
                    input.tool_name,
                    project,
                    input.execution_binding_hash,
                    input.policy_epoch as i64,
                    now
                ],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(approval_id) = existing {
            let sql =
                format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
            let record = tx.query_row(&sql, params![approval_id], map_row)?;
            tx.commit()?;
            return Ok(record);
        }
        let approval_id = format!("wc_appr_{}", uuid::Uuid::new_v4().simple());
        debug_assert!(is_valid_approval_id(&approval_id));
        let expires_at = now.checked_add(ttl).context("approval expiry overflow")?;
        tx.execute(
            "INSERT INTO human_approvals (approval_id, status, requester_principal, project,
                tool_name, risk_class, action_summary, execution_binding_hash, policy_epoch,
                workflow_session_id, created_at, expires_at, approval_origin)
             VALUES (?1, 'pending', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'tool_gate')",
            params![
                approval_id,
                input.requester_principal.trim(),
                project,
                input.tool_name.trim(),
                input.risk_class.as_str(),
                summary,
                input.execution_binding_hash,
                input.policy_epoch as i64,
                input.workflow_session_id,
                now,
                expires_at
            ],
        )?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        let record = tx.query_row(&sql, params![approval_id], map_row)?;
        tx.commit()?;
        Ok(record)
    }

    pub fn get_approval(&self, approval_id: &str) -> anyhow::Result<Option<HumanApprovalRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        Ok(conn
            .query_row(&sql, params![approval_id], map_row)
            .optional()?)
    }

    pub fn get_approval_stored(
        &self,
        approval_id: &str,
    ) -> anyhow::Result<Option<StoredApprovalRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        load_stored_approval(&conn, approval_id)
    }

    pub fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
        project: Option<&str>,
        limit: usize,
    ) -> anyhow::Result<Vec<HumanApprovalRecord>> {
        let limit = limit.clamp(1, MAX_APPROVAL_LIST_LIMIT) as i64;
        let conn = self.lock_connection(StoreDomain::Core);
        let status_filter = status.map(status_as_str);
        let project = project.map(str::trim).filter(|value| !value.is_empty());
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM human_approvals
             WHERE (?1 IS NULL OR status = ?1)
               AND (?2 IS NULL OR project = ?2)
             ORDER BY created_at DESC, approval_id DESC LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![status_filter, project, limit], map_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn decide_approval_internal(
        &self,
        approval_id: &str,
        approve: bool,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: Option<&str>,
        now: i64,
        expected_origin: Option<ApprovalOrigin>,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        if !is_valid_approval_id(approval_id) {
            return Ok(Err(ApprovalStoreError::InvalidApprovalId));
        }
        ensure!(
            !approver_principal.trim().is_empty()
                && !approver_kind.trim().is_empty()
                && !approver_channel.trim().is_empty(),
            "approver identity must be complete"
        );
        if let Err(error) = require_local_operator_session(approver_kind) {
            return Ok(Err(error));
        }
        let reason: Option<String> = reason.map(|value| {
            value
                .chars()
                .filter(|ch| !ch.is_control())
                .take(256)
                .collect()
        });
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let outcome = decide_approval_in_tx(
            &tx,
            approval_id,
            approve,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason.as_deref(),
            now,
            expected_origin,
        )?;
        match outcome {
            InternalDecision::Success(record) => {
                tx.commit()?;
                Ok(Ok(record))
            }
            InternalDecision::CommittedError(error) => {
                tx.commit()?;
                Ok(Err(error))
            }
            InternalDecision::BusinessError(error) => {
                drop(tx);
                Ok(Err(error))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decide_approval(
        &self,
        approval_id: &str,
        approve: bool,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: Option<&str>,
        now: i64,
    ) -> anyhow::Result<Result<HumanApprovalRecord, ApprovalStoreError>> {
        let result = self.decide_approval_internal(
            approval_id,
            approve,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason,
            now,
            None,
        )?;
        Ok(result.map(|stored| stored.record))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decide_plan_approval(
        &self,
        approval_id: &str,
        approve: bool,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: Option<&str>,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.decide_approval_internal(
            approval_id,
            approve,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason,
            now,
            Some(ApprovalOrigin::PlanApproval),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decide_acp_permission_approval(
        &self,
        approval_id: &str,
        approve: bool,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: Option<&str>,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.decide_approval_internal(
            approval_id,
            approve,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason,
            now,
            Some(ApprovalOrigin::AcpPermission),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn decide_budget_topup_approval(
        &self,
        approval_id: &str,
        approve: bool,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: Option<&str>,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.decide_approval_internal(
            approval_id,
            approve,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason,
            now,
            Some(ApprovalOrigin::BudgetTopup),
        )
    }

    fn revoke_approval_internal(
        &self,
        approval_id: &str,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: &str,
        now: i64,
        expected_origin: Option<ApprovalOrigin>,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        if !is_valid_approval_id(approval_id) {
            return Ok(Err(ApprovalStoreError::InvalidApprovalId));
        }
        ensure!(
            !approver_principal.trim().is_empty()
                && !approver_kind.trim().is_empty()
                && !approver_channel.trim().is_empty(),
            "approver identity must be complete"
        );
        if let Err(error) = require_local_operator_session(approver_kind) {
            return Ok(Err(error));
        }
        let reason: String = reason
            .chars()
            .filter(|ch| !ch.is_control())
            .take(256)
            .collect();
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(stored) = load_stored_approval(&tx, approval_id)? else {
            return Ok(Err(ApprovalStoreError::NotFound));
        };
        if let Some(expected) = expected_origin {
            if stored.approval_origin != expected {
                return Ok(Err(ApprovalStoreError::OriginMismatch));
            }
        }
        if let Err(error) = verify_stored_origin_binding(&stored) {
            return Ok(Err(error));
        }
        if matches!(
            stored.record.status,
            ApprovalStatus::Consumed
                | ApprovalStatus::Denied
                | ApprovalStatus::Revoked
                | ApprovalStatus::Expired
        ) {
            return Ok(Err(ApprovalStoreError::InvalidTransition));
        }
        if stored.approval_origin != ApprovalOrigin::ToolGate {
            if stored.record.status != ApprovalStatus::Pending {
                return Ok(Err(ApprovalStoreError::InvalidTransition));
            }
            if stored.record.expires_at <= now {
                if let Err(error) =
                    origin_side_effect_on_rejection(&tx, &stored, approval_id, false, now)
                {
                    return Ok(Err(error));
                }
                tx.execute(
                    "UPDATE human_approvals SET status = 'expired'
                     WHERE approval_id = ?1 AND status = 'pending'",
                    params![approval_id],
                )?;
                tx.commit()?;
                return Ok(Err(ApprovalStoreError::Expired));
            }
        }
        if let Err(error) = origin_side_effect_on_rejection(&tx, &stored, approval_id, true, now) {
            return Ok(Err(error));
        }
        tx.execute(
            "UPDATE human_approvals SET status = 'revoked', approver_principal = ?2,
                approver_kind = ?3, approver_channel = ?4, approver_peer_ip = ?5,
                decision_reason = ?6, decided_at = COALESCE(decided_at, ?7)
             WHERE approval_id = ?1",
            params![
                approval_id,
                approver_principal.trim(),
                approver_kind.trim(),
                approver_channel.trim(),
                approver_peer_ip,
                reason,
                now
            ],
        )?;
        let record = load_stored_approval(&tx, approval_id)?
            .ok_or_else(|| anyhow::anyhow!("approval disappeared after revoke"))?;
        tx.commit()?;
        Ok(Ok(record))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revoke_approval(
        &self,
        approval_id: &str,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: &str,
        now: i64,
    ) -> anyhow::Result<Result<HumanApprovalRecord, ApprovalStoreError>> {
        let result = self.revoke_approval_internal(
            approval_id,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason,
            now,
            None,
        )?;
        Ok(result.map(|stored| stored.record))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revoke_plan_approval(
        &self,
        approval_id: &str,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: &str,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.revoke_approval_internal(
            approval_id,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason,
            now,
            Some(ApprovalOrigin::PlanApproval),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revoke_acp_permission_approval(
        &self,
        approval_id: &str,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: &str,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.revoke_approval_internal(
            approval_id,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason,
            now,
            Some(ApprovalOrigin::AcpPermission),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn revoke_budget_topup_approval(
        &self,
        approval_id: &str,
        approver_principal: &str,
        approver_kind: &str,
        approver_channel: &str,
        approver_peer_ip: Option<&str>,
        reason: &str,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.revoke_approval_internal(
            approval_id,
            approver_principal,
            approver_kind,
            approver_channel,
            approver_peer_ip,
            reason,
            now,
            Some(ApprovalOrigin::BudgetTopup),
        )
    }

    fn expire_approval_internal(
        &self,
        approval_id: &str,
        now: i64,
        expected_origin: Option<ApprovalOrigin>,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        if !is_valid_approval_id(approval_id) {
            return Ok(Err(ApprovalStoreError::InvalidApprovalId));
        }
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(stored) = load_stored_approval(&tx, approval_id)? else {
            return Ok(Err(ApprovalStoreError::NotFound));
        };
        if let Some(expected) = expected_origin {
            if stored.approval_origin != expected {
                return Ok(Err(ApprovalStoreError::OriginMismatch));
            }
        }
        if let Err(error) = verify_stored_origin_binding(&stored) {
            return Ok(Err(error));
        }
        if stored.record.status != ApprovalStatus::Pending {
            return Ok(Err(ApprovalStoreError::InvalidTransition));
        }
        if let Err(error) = origin_side_effect_on_rejection(&tx, &stored, approval_id, false, now) {
            return Ok(Err(error));
        }
        tx.execute(
            "UPDATE human_approvals SET status = 'expired'
             WHERE approval_id = ?1 AND status = 'pending'",
            params![approval_id],
        )?;
        let record = load_stored_approval(&tx, approval_id)?
            .ok_or_else(|| anyhow::anyhow!("approval disappeared after expiry"))?;
        tx.commit()?;
        Ok(Ok(record))
    }

    pub fn expire_approval(
        &self,
        approval_id: &str,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.expire_approval_internal(approval_id, now, None)
    }

    pub fn expire_plan_approval(
        &self,
        approval_id: &str,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.expire_approval_internal(approval_id, now, Some(ApprovalOrigin::PlanApproval))
    }

    pub fn expire_acp_permission_approval(
        &self,
        approval_id: &str,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.expire_approval_internal(approval_id, now, Some(ApprovalOrigin::AcpPermission))
    }

    pub fn expire_budget_topup_approval(
        &self,
        approval_id: &str,
        now: i64,
    ) -> anyhow::Result<Result<StoredApprovalRecord, ApprovalStoreError>> {
        self.expire_approval_internal(approval_id, now, Some(ApprovalOrigin::BudgetTopup))
    }

    pub fn create_plan_approval(
        &self,
        input: &NewOriginApproval,
        binding: &PlanApprovalOriginBinding,
        now: i64,
    ) -> anyhow::Result<StoredApprovalRecord> {
        validate_new_origin_input(input, now)?;
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let stored = Self::create_plan_approval_in_tx(&tx, input, binding, now)?;
        tx.commit()?;
        Ok(stored)
    }

    pub(crate) fn create_plan_approval_in_tx(
        tx: &Transaction<'_>,
        input: &NewOriginApproval,
        binding: &PlanApprovalOriginBinding,
        now: i64,
    ) -> anyhow::Result<StoredApprovalRecord> {
        validate_new_origin_input(input, now)?;
        if binding.plan_id.trim().is_empty()
            || binding.goal_id.trim().is_empty()
            || binding.goal_revision == 0
            || binding.plan_spec_sha256.len() != 64
        {
            anyhow::bail!("invalid_plan_approval_binding");
        }
        if let Some(control_plan_id) = input.control_plan_id.as_deref() {
            if control_plan_id != binding.plan_id {
                anyhow::bail!("approval_origin_binding_mismatch");
            }
        }
        let (binding_json, binding_sha256) =
            serialize_origin_binding(ApprovalOrigin::PlanApproval, binding)?;
        let plan: Option<(String, i64, String, String, Option<String>)> = tx
            .query_row(
                "SELECT goal_id, goal_revision, plan_spec_sha256, approval_status, pending_approval_id
                 FROM wc_control_plans WHERE plan_id = ?1",
                [binding.plan_id.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((goal_id, goal_revision, plan_spec_sha256, approval_status, pending_approval_id)) =
            plan
        else {
            anyhow::bail!("control_plan_not_found");
        };
        if goal_id != binding.goal_id
            || goal_revision != binding.goal_revision as i64
            || plan_spec_sha256 != binding.plan_spec_sha256
        {
            anyhow::bail!("approval_origin_binding_mismatch");
        }
        if approval_status != "planned" {
            anyhow::bail!("control_plan_not_awaiting_approval");
        }
        if let Some(existing_id) = pending_approval_id.as_deref() {
            handle_existing_pending_approval_in_tx(tx, existing_id, now)?;
        }
        let approval_id = insert_origin_approval_row(
            tx,
            input,
            ApprovalOrigin::PlanApproval,
            Some(binding.plan_id.clone()),
            &binding_json,
            &binding_sha256,
            now,
        )?;
        Database::link_control_plan_pending_approval_in_tx(
            tx,
            &binding.plan_id,
            &approval_id,
            now.saturating_mul(1000),
        )?;
        load_stored_approval(tx, &approval_id)?.ok_or_else(|| anyhow::anyhow!("approval_not_found"))
    }

    pub fn create_acp_permission_approval(
        &self,
        input: &NewOriginApproval,
        binding: &AcpPermissionOriginBinding,
        permission_timeout_secs: i64,
        run_deadline_unix_secs: Option<i64>,
        now: i64,
    ) -> anyhow::Result<StoredApprovalRecord> {
        validate_new_origin_input(input, now)?;
        if !(1..=MAX_APPROVAL_TTL_SECS).contains(&permission_timeout_secs) {
            anyhow::bail!("invalid_acp_permission_timeout");
        }
        if binding.run_id.trim().is_empty()
            || binding.provider_instance_id.trim().is_empty()
            || binding.session_id.trim().is_empty()
            || binding.rpc_request_id.trim().is_empty()
            || binding.tool_call_hash.trim().is_empty()
            || binding.option_id.trim().is_empty()
            || binding.attempt_fence == 0
        {
            anyhow::bail!("invalid_acp_permission_binding");
        }
        if binding
            .option_id
            .trim()
            .eq_ignore_ascii_case("allow_always")
        {
            anyhow::bail!("acp_permission_allow_always_forbidden");
        }
        if input.expires_at <= now {
            anyhow::bail!("acp_permission_expired");
        }
        let timeout_expiry = now
            .checked_add(permission_timeout_secs)
            .ok_or_else(|| anyhow::anyhow!("acp_permission_expiry_overflow"))?;
        let max_expiry = match run_deadline_unix_secs {
            Some(deadline) => timeout_expiry.min(deadline),
            None => timeout_expiry,
        };
        if max_expiry <= now || input.expires_at > max_expiry {
            anyhow::bail!("acp_permission_expiry_exceeds_cap");
        }
        let (binding_json, binding_sha256) =
            serialize_origin_binding(ApprovalOrigin::AcpPermission, binding)?;
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let approval_id = insert_origin_approval_row(
            &tx,
            input,
            ApprovalOrigin::AcpPermission,
            input.control_plan_id.clone(),
            &binding_json,
            &binding_sha256,
            now,
        )?;
        let stored = load_stored_approval(&tx, &approval_id)?
            .ok_or_else(|| anyhow::anyhow!("approval_not_found"))?;
        tx.commit()?;
        Ok(stored)
    }

    pub fn create_budget_topup_approval(
        &self,
        input: &NewOriginApproval,
        binding: &BudgetTopupOriginBinding,
        now: i64,
    ) -> anyhow::Result<StoredApprovalRecord> {
        validate_new_origin_input(input, now)?;
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let stored = Self::create_budget_topup_approval_in_tx(&tx, input, binding, now)?;
        tx.commit()?;
        Ok(stored)
    }

    pub(crate) fn create_budget_topup_approval_in_tx(
        tx: &Transaction<'_>,
        input: &NewOriginApproval,
        binding: &BudgetTopupOriginBinding,
        now: i64,
    ) -> anyhow::Result<StoredApprovalRecord> {
        validate_new_origin_input(input, now)?;
        if binding.budget_id.trim().is_empty()
            || binding.scope_id.trim().is_empty()
            || binding.cap_delta == 0
        {
            anyhow::bail!("invalid_budget_topup_binding");
        }
        if binding.expected_status != BudgetStatus::Exhausted {
            anyhow::bail!("invalid_budget_topup_binding");
        }
        let (binding_json, binding_sha256) =
            serialize_origin_binding(ApprovalOrigin::BudgetTopup, binding)?;
        let budget: Option<(String, String, Option<String>, String, Option<String>)> = tx
            .query_row(
                "SELECT scope_kind, scope_id, attempt_id, status, pending_topup_approval_id
                 FROM wc_task_budgets WHERE budget_id = ?1",
                [binding.budget_id.as_str()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((scope_kind, scope_id, attempt_id, status, pending_topup_approval_id)) = budget
        else {
            anyhow::bail!("budget_not_found");
        };
        if scope_kind != binding.scope_kind.as_str() || scope_id != binding.scope_id {
            anyhow::bail!("budget_topup_scope_mismatch");
        }
        if let Some(attempt_id) = attempt_id.as_deref() {
            if attempt_id != binding.attempt_id {
                anyhow::bail!("budget_topup_attempt_mismatch");
            }
        }
        if status != "exhausted" {
            anyhow::bail!("budget_not_exhausted");
        }
        if let Some(existing_id) = pending_topup_approval_id.as_deref() {
            handle_existing_pending_approval_in_tx(tx, existing_id, now)?;
        }
        let approval_id = insert_origin_approval_row(
            tx,
            input,
            ApprovalOrigin::BudgetTopup,
            input.control_plan_id.clone(),
            &binding_json,
            &binding_sha256,
            now,
        )?;
        let changed = tx.execute(
            "UPDATE wc_task_budgets
             SET pending_topup_approval_id = ?2, updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
             WHERE budget_id = ?1 AND status = 'exhausted'",
            params![binding.budget_id, approval_id, now.saturating_mul(1000)],
        )?;
        if changed != 1 {
            anyhow::bail!("budget_not_exhausted");
        }
        load_stored_approval(tx, &approval_id)?.ok_or_else(|| anyhow::anyhow!("approval_not_found"))
    }

    /// Atomically create one keyed pending budget-topup approval inside one
    /// BEGIN IMMEDIATE idempotency transaction.
    pub fn create_budget_topup_approval_idempotent(
        &self,
        input: &NewOriginApproval,
        binding: &BudgetTopupOriginBinding,
        idempotency_key: &str,
        request: &serde_json::Value,
        now: i64,
    ) -> anyhow::Result<crate::ControlPlaneIdempotencyOutcome> {
        self.run_control_plane_idempotent_operation(
            &input.requester_principal,
            "request_budget_topup",
            idempotency_key,
            request,
            now.saturating_mul(1000),
            |tx| {
                let stored = Self::create_budget_topup_approval_in_tx(tx, input, binding, now)?;
                let response_json = serde_json::json!({
                    "budget_id": binding.budget_id,
                    "approval_id": stored.record.approval_id,
                    "approval_origin": stored.approval_origin.as_str(),
                    "status": "pending",
                    "projected_state": "awaiting_approval",
                    "replayed": false,
                })
                .to_string();
                Ok(crate::ControlPlaneIdempotentResponse {
                    resource_id: stored.record.approval_id,
                    response_json,
                })
            },
        )
    }

    /// Atomically consume an approved one-shot `tool_gate` approval before
    /// tool execution.
    pub fn consume_approved_execution(
        &self,
        approval_id: &str,
        expected_binding_hash: &str,
        expected_requester_principal: &str,
        now: i64,
    ) -> Result<HumanApprovalRecord, ApprovalConsumeError> {
        if !is_valid_approval_id(approval_id) {
            return Err(ApprovalConsumeError::NotFound);
        }
        let mut conn = self.lock_connection(StoreDomain::Core);
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|_| ApprovalConsumeError::NotFound)?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        let stored = match tx
            .query_row(&sql, params![approval_id], map_stored_row)
            .optional()
        {
            Ok(Some(stored)) => stored,
            Ok(None) => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotFound);
            }
            Err(_) => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotFound);
            }
        };
        if verify_stored_origin_binding(&stored).is_err() {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::OriginBindingMismatch);
        }
        if stored.approval_origin != ApprovalOrigin::ToolGate {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::OriginNotToolGate);
        }
        let record = stored.record;
        match record.status {
            ApprovalStatus::Consumed => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::AlreadyConsumed);
            }
            ApprovalStatus::Approved => {}
            ApprovalStatus::Expired => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::Expired);
            }
            ApprovalStatus::Pending | ApprovalStatus::Denied | ApprovalStatus::Revoked => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotApproved);
            }
        }
        if record.consumed_at.is_some() {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::AlreadyConsumed);
        }
        if record.expires_at <= now {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::Expired);
        }
        if record.requester_principal != expected_requester_principal {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::PrincipalMismatch);
        }
        if record.execution_binding_hash != expected_binding_hash {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::BindingMismatch);
        }
        let changed = match tx.execute(
            "UPDATE human_approvals SET status='consumed', consumed_at=?1
             WHERE approval_id=?2 AND status='approved' AND consumed_at IS NULL
               AND expires_at > ?1 AND execution_binding_hash=?3 AND requester_principal=?4
               AND approval_origin='tool_gate'",
            params![
                now,
                approval_id,
                expected_binding_hash,
                expected_requester_principal
            ],
        ) {
            Ok(changed) => changed,
            Err(_) => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotFound);
            }
        };
        if changed != 1 {
            let _ = tx.rollback();
            return Err(ApprovalConsumeError::AlreadyConsumed);
        }
        let record = match tx.query_row(&sql, params![approval_id], map_row) {
            Ok(record) => record,
            Err(_) => {
                let _ = tx.rollback();
                return Err(ApprovalConsumeError::NotFound);
            }
        };
        if tx.commit().is_err() {
            return Err(ApprovalConsumeError::NotFound);
        }
        Ok(record)
    }

    pub fn record_approval_execution_outcome(
        &self,
        approval_id: &str,
        outcome: &str,
    ) -> anyhow::Result<Result<HumanApprovalRecord, ApprovalConsumeError>> {
        if !matches!(
            outcome,
            "completed" | "failed" | "outcome_unknown" | "cancelled"
        ) {
            return Ok(Err(ApprovalConsumeError::OutcomeMutationRejected));
        }
        let conn = self.lock_connection(StoreDomain::Core);
        let changed = conn.execute(
            "UPDATE human_approvals SET execution_outcome = ?2
             WHERE approval_id = ?1 AND status = 'consumed' AND execution_outcome IS NULL",
            params![approval_id, outcome],
        )?;
        let sql = format!("SELECT {SELECT_COLUMNS} FROM human_approvals WHERE approval_id = ?1");
        let record = conn
            .query_row(&sql, params![approval_id], map_row)
            .optional()?;
        match record {
            Some(record)
                if changed == 1 || record.execution_outcome.as_deref() == Some(outcome) =>
            {
                Ok(Ok(record))
            }
            Some(_) => Ok(Err(ApprovalConsumeError::NotApproved)),
            None => Ok(Err(ApprovalConsumeError::NotFound)),
        }
    }

    /// Bounded retention: never removes active unexpired approved rows or rows
    /// referenced by active control-plane state.
    pub fn purge_stale_approvals(&self, now: i64) -> anyhow::Result<usize> {
        let cutoff = now.saturating_sub(APPROVAL_RETENTION_SECS);
        let conn = self.lock_connection(StoreDomain::Core);
        let guard = crate::schema::approval_reference_guard_sql(&conn)?;
        let sql = format!(
            "DELETE FROM human_approvals
             WHERE status IN ('expired', 'consumed', 'denied', 'revoked')
               AND COALESCE(consumed_at, decided_at, expires_at, created_at) <= ?1
               AND NOT (status = 'approved' AND consumed_at IS NULL AND expires_at > ?2)
               {guard}"
        );
        let deleted = conn.execute(&sql, params![cutoff, now])?;
        Ok(deleted)
    }

    pub fn purge_stale_approvals_batch(&self, now: i64, limit: i64) -> anyhow::Result<usize> {
        let cutoff = now.saturating_sub(APPROVAL_RETENTION_SECS);
        let limit = limit.max(1);
        let conn = self.lock_connection(StoreDomain::Core);
        let guard = crate::schema::approval_reference_guard_sql(&conn)?;
        let sql = format!(
            "DELETE FROM human_approvals WHERE rowid IN (
                SELECT rowid FROM human_approvals
                WHERE status IN ('expired', 'consumed', 'denied', 'revoked')
                  AND COALESCE(consumed_at, decided_at, expires_at, created_at) <= ?1
                  {guard}
                LIMIT ?2)"
        );
        let deleted = conn.execute(&sql, params![cutoff, limit])?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webcodex_core::control_plane::{origin_binding_sha256_for_value, ApprovalOrigin};

    fn new_pending() -> NewPendingApproval {
        NewPendingApproval {
            requester_principal: "agent:worker".into(),
            project: Some("demo".into()),
            tool_name: "write_project_file".into(),
            risk_class: HighRiskClass::ProtectedPathWrite,
            action_summary: "write file with token wc_pat_1234567890".into(),
            execution_binding_hash: "hash-1".into(),
            policy_epoch: 1,
            workflow_session_id: None,
            ttl_secs: Some(600),
        }
    }

    fn new_origin_input(tool_name: &str, expires_at: i64) -> NewOriginApproval {
        NewOriginApproval {
            requester_principal: "agent:worker".into(),
            project: Some("demo".into()),
            tool_name: tool_name.into(),
            risk_class: HighRiskClass::DestructiveMutation,
            action_summary: "origin approval".into(),
            execution_binding_hash: "binding-origin".into(),
            policy_epoch: 1,
            workflow_session_id: None,
            agent_task_id: None,
            agent_task_attempt_id: None,
            control_plan_id: None,
            expires_at,
        }
    }

    #[test]
    fn approval_lifecycle_is_one_shot_and_redacts_summary() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("state.db")).unwrap();
        let pending = db
            .create_or_reuse_pending_approval(&new_pending(), 100)
            .unwrap();
        assert!(!pending.action_summary.contains("wc_pat_1234567890"));
        assert!(pending.action_summary.len() <= MAX_ACTION_SUMMARY_BYTES);
        let reused = db
            .create_or_reuse_pending_approval(&new_pending(), 101)
            .unwrap();
        assert_eq!(reused.approval_id, pending.approval_id);
        let approved = db
            .decide_approval(
                &pending.approval_id,
                true,
                "local_operator:1",
                "local_operator_session",
                "desktop_local",
                Some("127.0.0.1"),
                None,
                102,
            )
            .unwrap()
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);
        assert!(db
            .consume_approved_execution(&pending.approval_id, "hash-x", "agent:worker", 103)
            .is_err());
        assert!(db
            .consume_approved_execution(&pending.approval_id, "hash-1", "agent:other", 103)
            .is_err());
        let consumed = db
            .consume_approved_execution(&pending.approval_id, "hash-1", "agent:worker", 103)
            .unwrap();
        assert_eq!(consumed.status, ApprovalStatus::Consumed);
        assert_eq!(
            db.consume_approved_execution(&pending.approval_id, "hash-1", "agent:worker", 104)
                .unwrap_err(),
            ApprovalConsumeError::AlreadyConsumed
        );
    }

    #[test]
    fn expired_and_active_approval_retention() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("state.db")).unwrap();
        let pending = db
            .create_or_reuse_pending_approval(&new_pending(), 100)
            .unwrap();
        let denied = db
            .decide_approval(
                &pending.approval_id,
                false,
                "op",
                "local_operator_session",
                "cli_local",
                None,
                None,
                110,
            )
            .unwrap()
            .unwrap();
        assert_eq!(denied.status, ApprovalStatus::Denied);
        assert!(db.purge_stale_approvals(111).unwrap() == 0);
        assert_eq!(
            db.purge_stale_approvals(110 + APPROVAL_RETENTION_SECS + 1)
                .unwrap(),
            1
        );
    }

    #[test]
    fn decide_and_revoke_enforce_local_operator_session_at_store_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("operator-gate.db")).unwrap();
        let pending = db
            .create_or_reuse_pending_approval(&new_pending(), 100)
            .unwrap();
        for kind in ["model_pat", "admin_pat", "admin_session", "local_operator"] {
            let error = db
                .decide_approval(
                    &pending.approval_id,
                    true,
                    "principal",
                    kind,
                    "http",
                    None,
                    None,
                    101,
                )
                .unwrap()
                .unwrap_err();
            assert_eq!(error, ApprovalStoreError::OperatorAuthorityRequired);
            let revoke_error = db
                .revoke_approval(
                    &pending.approval_id,
                    "principal",
                    kind,
                    "http",
                    None,
                    "revoked",
                    102,
                )
                .unwrap()
                .unwrap_err();
            assert_eq!(revoke_error, ApprovalStoreError::OperatorAuthorityRequired);
        }
        // Row remains pending after rejected operator attempts.
        let still = db.get_approval(&pending.approval_id).unwrap().unwrap();
        assert_eq!(still.status, ApprovalStatus::Pending);
        assert!(still.approver_kind.is_none());
        // local_operator_session succeeds.
        let approved = db
            .decide_approval(
                &pending.approval_id,
                true,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                None,
                103,
            )
            .unwrap()
            .unwrap();
        assert_eq!(approved.status, ApprovalStatus::Approved);
        let revoked = db
            .revoke_approval(
                &pending.approval_id,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                "operator_revoked",
                104,
            )
            .unwrap()
            .unwrap();
        assert_eq!(revoked.status, ApprovalStatus::Revoked);
    }

    #[test]
    fn origin_binding_hashes_are_recomputed_and_null_rejected_for_non_tool_gate() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("origin-binding.db")).unwrap();
        let binding = AcpPermissionOriginBinding {
            run_id: "run-1".into(),
            provider_instance_id: "provider-1".into(),
            session_id: "session-1".into(),
            rpc_request_id: "rpc-1".into(),
            tool_call_hash: "a".repeat(64),
            option_id: "allow_once".into(),
            attempt_fence: 7,
        };
        let approval = db
            .create_acp_permission_approval(
                &new_origin_input("acp_permission", 150),
                &binding,
                60,
                Some(500),
                100,
            )
            .unwrap();
        assert_eq!(approval.approval_origin, ApprovalOrigin::AcpPermission);
        let expected_hash = origin_binding_sha256_for_value(
            ApprovalOrigin::AcpPermission,
            &serde_json::to_value(&binding).unwrap(),
        )
        .unwrap();
        assert_eq!(
            approval.origin_binding_sha256.as_deref(),
            Some(expected_hash.as_str())
        );

        // Tampered hash fails closed on decide/revoke.
        db.conn_for_tests()
            .execute(
                "UPDATE human_approvals SET origin_binding_sha256 = ?2 WHERE approval_id = ?1",
                params![approval.record.approval_id, "0".repeat(64)],
            )
            .unwrap();
        let tampered = db
            .decide_acp_permission_approval(
                &approval.record.approval_id,
                true,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                None,
                110,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(tampered, ApprovalStoreError::OriginBindingMismatch);

        // NULL origin binding is rejected fail-closed for non-tool_gate rows.
        db.conn_for_tests()
            .execute(
                "UPDATE human_approvals SET origin_binding_json = NULL, origin_binding_sha256 = NULL WHERE approval_id = ?1",
                params![approval.record.approval_id],
            )
            .unwrap();
        let null_error = db
            .decide_acp_permission_approval(
                &approval.record.approval_id,
                true,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                None,
                111,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(null_error, ApprovalStoreError::OriginBindingMismatch);

        // Recomputation also catches modified binding JSON.
        let valid = db
            .create_acp_permission_approval(
                &new_origin_input("acp_permission", 150),
                &binding,
                60,
                Some(500),
                100,
            )
            .unwrap();
        db.conn_for_tests()
            .execute(
                "UPDATE human_approvals SET origin_binding_json = ?2 WHERE approval_id = ?1",
                params![
                    valid.record.approval_id,
                    serde_json::to_string(&{
                        let mut modified = binding.clone();
                        modified.option_id = "allow_once_other".into();
                        modified
                    })
                    .unwrap()
                ],
            )
            .unwrap();
        let mismatch = db
            .revoke_acp_permission_approval(
                &valid.record.approval_id,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                "revoked",
                112,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(mismatch, ApprovalStoreError::OriginBindingMismatch);
    }

    #[test]
    fn acp_permission_creation_enforces_expiry_cap_and_never_allow_always() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("acp-permission.db")).unwrap();
        let binding = AcpPermissionOriginBinding {
            run_id: "run-1".into(),
            provider_instance_id: "provider-1".into(),
            session_id: "session-1".into(),
            rpc_request_id: "rpc-1".into(),
            tool_call_hash: "a".repeat(64),
            option_id: "allow_once".into(),
            attempt_fence: 7,
        };
        // expires_at exceeds timeout.
        assert!(db
            .create_acp_permission_approval(
                &new_origin_input("acp_permission", 200),
                &binding,
                30,
                Some(500),
                100,
            )
            .is_err());
        // timeout expiry exceeds run deadline.
        assert!(db
            .create_acp_permission_approval(
                &new_origin_input("acp_permission", 180),
                &binding,
                60,
                Some(150),
                100,
            )
            .is_err());
        // allow_always is never permitted.
        let mut allow_always = binding.clone();
        allow_always.option_id = "allow_always".into();
        assert!(db
            .create_acp_permission_approval(
                &new_origin_input("acp_permission", 130),
                &allow_always,
                60,
                None,
                100,
            )
            .is_err());
        // Within min(timeout, deadline) succeeds.
        let created = db
            .create_acp_permission_approval(
                &new_origin_input("acp_permission", 130),
                &binding,
                60,
                Some(140),
                100,
            )
            .unwrap();
        assert_eq!(created.record.status, ApprovalStatus::Pending);
    }

    #[test]
    fn consume_approved_execution_rejects_non_tool_gate_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("consume-origin.db")).unwrap();
        let binding = AcpPermissionOriginBinding {
            run_id: "run-1".into(),
            provider_instance_id: "provider-1".into(),
            session_id: "session-1".into(),
            rpc_request_id: "rpc-1".into(),
            tool_call_hash: "a".repeat(64),
            option_id: "allow_once".into(),
            attempt_fence: 7,
        };
        let approval = db
            .create_acp_permission_approval(
                &new_origin_input("acp_permission", 150),
                &binding,
                60,
                None,
                100,
            )
            .unwrap();
        let approved = db
            .decide_acp_permission_approval(
                &approval.record.approval_id,
                true,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                None,
                110,
            )
            .unwrap()
            .unwrap();
        assert_eq!(approved.record.status, ApprovalStatus::Consumed);
        let reject = db
            .consume_approved_execution(
                &approval.record.approval_id,
                "binding-origin",
                "agent:worker",
                111,
            )
            .unwrap_err();
        assert_eq!(reject, ApprovalConsumeError::OriginNotToolGate);
    }

    #[test]
    fn budget_topup_deny_fails_exhausted_task_as_budget_exceeded() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("budget-topup-approval.db")).unwrap();
        let conn = db.conn_for_tests();
        conn.execute(
            "INSERT OR IGNORE INTO wc_agent_identities (
                agent_id, owner_principal_kind, owner_principal_digest, handle,
                display_name, description, specialty_labels_json, profile_revision,
                created_at_unix_ms, updated_at_unix_ms, current_controller_generation
             ) VALUES ('agent-1', 'user', 'digest', 'agent-1', 'agent-1', '', '[]', 1, 1, 1, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_agent_tasks (
                task_id, owner_principal_kind, owner_principal_digest, title, instruction,
                state, latest_attempt_id, created_at_unix_ms, updated_at_unix_ms
             ) VALUES ('wc_agent_task_bt', 'user', 'digest', 'task', 'instruction',
                       'active', 'attempt-bt', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_agent_task_attempts (
                attempt_id, task_id, attempt_number, assignee_agent_id, state,
                lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                created_at_unix_ms, started_at_unix_ms
             ) VALUES ('attempt-bt', 'wc_agent_task_bt', 1, 'agent-1', 'active', 999999,
                       'fence-bt', 1, 1, 1)",
            [],
        )
        .unwrap();
        drop(conn);
        let budget = db
            .create_budget(
                &crate::task_budgets::NewTaskBudget {
                    scope_kind: webcodex_core::control_plane::BudgetScopeKind::Task,
                    scope_id: "wc_agent_task_bt".into(),
                    attempt_id: None,
                    max_concurrent_workers: 1,
                    max_wall_time_secs: None,
                    max_tool_calls: Some(1),
                    max_artifact_bytes: None,
                    max_tokens_total: None,
                    max_cost_usd_micros: None,
                    soft_warn_pct: 80,
                    exhaustion_action:
                        webcodex_core::control_plane::BudgetExhaustionAction::AwaitApproval,
                    currency: "USD".into(),
                },
                10,
            )
            .unwrap();
        db.record_tool_call_usage(&budget.budget_id, 1, 11).unwrap();
        let binding = BudgetTopupOriginBinding {
            budget_id: budget.budget_id.clone(),
            scope_kind: webcodex_core::control_plane::BudgetScopeKind::Task,
            scope_id: "wc_agent_task_bt".into(),
            attempt_id: "attempt-bt".into(),
            cap_delta: 2,
            expected_status: BudgetStatus::Exhausted,
            dimension: None,
        };
        let approval = db
            .create_budget_topup_approval(&new_origin_input("budget_topup", 300), &binding, 20)
            .unwrap();
        let denied = db
            .decide_budget_topup_approval(
                &approval.record.approval_id,
                false,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                Some("denied"),
                21,
            )
            .unwrap()
            .unwrap();
        assert_eq!(denied.record.status, ApprovalStatus::Denied);
        let (state, failure_class): (String, Option<String>) = db
            .conn_for_tests()
            .query_row(
                "SELECT state, failure_class FROM wc_agent_tasks WHERE task_id = 'wc_agent_task_bt'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "failed");
        assert_eq!(failure_class.as_deref(), Some("budget_exceeded"));
    }

    #[test]
    fn budget_topup_duplicate_expiry_and_stale_revoke_guards() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("budget-topup-races.db")).unwrap();
        let conn = db.conn_for_tests();
        conn.execute(
            "INSERT OR IGNORE INTO wc_agent_identities (
                agent_id, owner_principal_kind, owner_principal_digest, handle,
                display_name, description, specialty_labels_json, profile_revision,
                created_at_unix_ms, updated_at_unix_ms, current_controller_generation
             ) VALUES ('agent-1', 'user', 'digest', 'agent-1', 'agent-1', '', '[]', 1, 1, 1, 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_agent_tasks (
                task_id, owner_principal_kind, owner_principal_digest, title, instruction,
                state, latest_attempt_id, created_at_unix_ms, updated_at_unix_ms
             ) VALUES ('wc_agent_task_race', 'user', 'digest', 'task', 'instruction',
                       'active', 'attempt-race', 1, 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_agent_task_attempts (
                attempt_id, task_id, attempt_number, assignee_agent_id, state,
                lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                created_at_unix_ms, started_at_unix_ms
             ) VALUES ('attempt-race', 'wc_agent_task_race', 1, 'agent-1', 'active', 999999,
                       'fence-race', 1, 1, 1)",
            [],
        )
        .unwrap();
        drop(conn);
        let budget = db
            .create_budget(
                &crate::task_budgets::NewTaskBudget {
                    scope_kind: webcodex_core::control_plane::BudgetScopeKind::Task,
                    scope_id: "wc_agent_task_race".into(),
                    attempt_id: None,
                    max_concurrent_workers: 1,
                    max_wall_time_secs: None,
                    max_tool_calls: Some(1),
                    max_artifact_bytes: None,
                    max_tokens_total: None,
                    max_cost_usd_micros: None,
                    soft_warn_pct: 80,
                    exhaustion_action:
                        webcodex_core::control_plane::BudgetExhaustionAction::AwaitApproval,
                    currency: "USD".into(),
                },
                10,
            )
            .unwrap();
        db.record_tool_call_usage(&budget.budget_id, 1, 11).unwrap();
        let binding = BudgetTopupOriginBinding {
            budget_id: budget.budget_id.clone(),
            scope_kind: webcodex_core::control_plane::BudgetScopeKind::Task,
            scope_id: "wc_agent_task_race".into(),
            attempt_id: "attempt-race".into(),
            cap_delta: 2,
            expected_status: BudgetStatus::Exhausted,
            dimension: None,
        };
        let first = db
            .create_budget_topup_approval(&new_origin_input("budget_topup", 120), &binding, 100)
            .unwrap();
        // Duplicate pending approval fails closed while unexpired.
        let duplicate = db
            .create_budget_topup_approval(&new_origin_input("budget_topup", 170), &binding, 110)
            .unwrap_err()
            .to_string();
        assert!(duplicate.contains("pending_approval_exists"), "{duplicate}");
        assert_eq!(
            db.get_budget(&budget.budget_id)
                .unwrap()
                .unwrap()
                .pending_topup_approval_id
                .as_deref(),
            Some(first.record.approval_id.as_str())
        );
        // After expiry, the old approval is marked expired before linking a new one.
        let second = db
            .create_budget_topup_approval(&new_origin_input("budget_topup", 190), &binding, 130)
            .unwrap();
        let expired = db
            .get_approval_stored(&first.record.approval_id)
            .unwrap()
            .unwrap();
        assert_eq!(expired.record.status, ApprovalStatus::Expired);
        assert_eq!(
            db.get_budget(&budget.budget_id)
                .unwrap()
                .unwrap()
                .pending_topup_approval_id
                .as_deref(),
            Some(second.record.approval_id.as_str())
        );
        let approved = db
            .decide_budget_topup_approval(
                &second.record.approval_id,
                true,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                None,
                131,
            )
            .unwrap()
            .unwrap();
        assert_eq!(approved.record.status, ApprovalStatus::Consumed);
        let topped_up = db.get_budget(&budget.budget_id).unwrap().unwrap();
        assert_eq!(topped_up.max_tool_calls, Some(3));
        assert_eq!(topped_up.status, BudgetStatus::Active);
        // Revoking the stale first approval cannot touch the topped-up task.
        let stale = db
            .revoke_budget_topup_approval(
                &first.record.approval_id,
                "local_operator:1",
                LOCAL_OPERATOR_SESSION_KIND,
                "desktop_local",
                None,
                "stale",
                140,
            )
            .unwrap();
        assert!(stale.is_err());
        let budget_after = db.get_budget(&budget.budget_id).unwrap().unwrap();
        assert_eq!(budget_after.status, BudgetStatus::Active);
        assert_eq!(budget_after.max_tool_calls, Some(3));
        let (state, failure_class): (String, Option<String>) = db
            .conn_for_tests()
            .query_row(
                "SELECT state, failure_class FROM wc_agent_tasks WHERE task_id = 'wc_agent_task_race'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(state, "active");
        assert_eq!(failure_class, None);
    }
}
