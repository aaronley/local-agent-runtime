//! Shared post-register Runner session loop.
//!
//! Both long-lived Runner transports — WebSocket (`runner_ws`) and custom QUIC
//! (`runner_quic`) — run the *same* session once a connection is registered:
//! a request pump that drains the shared registry queue and pushes `Request`
//! envelopes, a reader loop that dispatches `Result`/`PersistentShellResult`/
//! `JobUpdate`/`Ping`/`Pong`/`RuntimeMetadata`/`Goodbye` envelopes into the
//! connection-scoped registry lease, and a teardown that stops the pump, joins
//! the writer, and reconciles the disconnect. The only differences are the
//! wire I/O (how a frame is read or written) and a log label. This module owns
//! that shared loop; the two
//! transport modules own transport-specific registration, auth, and I/O.
//!
//! Connection-lease scoping: every registry call below takes the
//! `connection_id` so a stale same-instance reconnect cannot consume or
//! refresh the newer connection's lease. This mirrors the polling transport's
//! `*_for_connection` discipline.

use crate::auth::{AuthContext, SCOPE_AGENT_REGISTER};
use crate::runner_http::{
    effective_register_owner, enforce_register_owner, require_runner_transport_scope,
    RunnerRegistry, RunnerStreamMetricOutcome, RunnerTransport,
};
use crate::runner_protocol::{
    ExecutionSecurityContext, RevokeSecretLeaseRequest, RunnerEnvelope, RunnerPollRequest,
    RunnerRegisterRequest, RunnerRequest,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use webcodex_core::control_plane::AcpPermissionOriginBinding;
use webcodex_core::security_plane::HighRiskClass;

static RUNNER_CONTROL_CHANNELS: OnceLock<StdMutex<HashMap<String, mpsc::Sender<RunnerEnvelope>>>> =
    OnceLock::new();

const MAX_HUB_REVOCATIONS: usize = 10_000;

#[derive(Default)]
struct RevocationHub {
    revocations: BTreeMap<String, RevokeSecretLeaseRequest>,
    delivered: HashMap<String, HashSet<String>>,
    acked: HashMap<String, HashSet<String>>,
}

static RUNNER_REVOCATION_HUBS: OnceLock<StdMutex<HashMap<PathBuf, RevocationHub>>> =
    OnceLock::new();

fn revocation_hubs() -> &'static StdMutex<HashMap<PathBuf, RevocationHub>> {
    RUNNER_REVOCATION_HUBS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn revocation_db_key(db: &crate::Database) -> PathBuf {
    db.state_path().to_path_buf()
}

fn pending_revocation_requests(db: &crate::Database) -> Vec<RevokeSecretLeaseRequest> {
    match db.list_pending_secret_lease_revocations(500) {
        Ok(records) => records
            .into_iter()
            .map(|record| RevokeSecretLeaseRequest {
                lease_id: record.lease_id,
                target_kind: record.target_kind,
                target_id: record.target_id,
            })
            .collect(),
        Err(error) => {
            tracing::warn!(%error, "failed to query pending secret lease revocations");
            Vec::new()
        }
    }
}

pub(crate) fn record_revocation_in_hub(db: &crate::Database, request: RevokeSecretLeaseRequest) {
    let mut hubs = revocation_hubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let hub = hubs.entry(revocation_db_key(db)).or_default();
    hub.revocations.insert(request.lease_id.clone(), request);
    while hub.revocations.len() > MAX_HUB_REVOCATIONS {
        if let Some(oldest) = hub.revocations.keys().next().cloned() {
            hub.revocations.remove(&oldest);
        } else {
            break;
        }
    }
}

fn cache_pending_revocations(db: &crate::Database) {
    for request in pending_revocation_requests(db) {
        record_revocation_in_hub(db, request);
    }
}

/// Pending revocations not yet delivered to this polling Runner client.
pub(crate) fn pending_revocations_for_poll(
    db: &Arc<crate::Database>,
    client_id: &str,
) -> Vec<RevokeSecretLeaseRequest> {
    cache_pending_revocations(db);
    let mut hubs = revocation_hubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let hub = hubs.entry(revocation_db_key(db)).or_default();
    let mut candidates = Vec::new();
    for (lease_id, request) in &hub.revocations {
        if hub
            .acked
            .get(client_id)
            .is_some_and(|acked| acked.contains(lease_id))
            || hub
                .delivered
                .get(client_id)
                .is_some_and(|delivered| delivered.contains(lease_id))
        {
            continue;
        }
        candidates.push(request.clone());
    }
    if !candidates.is_empty() {
        let delivered = hub.delivered.entry(client_id.to_string()).or_default();
        for request in &candidates {
            delivered.insert(request.lease_id.clone());
        }
    }
    candidates
}

/// Pending revocations for one streaming Runner connection. Un-acked entries
/// re-deliver on reconnect until that exact client acknowledges them.
pub(crate) fn pending_revocations_for_stream(
    db: &Arc<crate::Database>,
    client_id: &str,
) -> Vec<RevokeSecretLeaseRequest> {
    cache_pending_revocations(db);
    let mut hubs = revocation_hubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let hub = hubs.entry(revocation_db_key(db)).or_default();
    let mut candidates = Vec::new();
    for (lease_id, request) in &hub.revocations {
        if hub
            .acked
            .get(client_id)
            .is_some_and(|acked| acked.contains(lease_id))
        {
            continue;
        }
        candidates.push(request.clone());
    }
    if !candidates.is_empty() {
        let delivered = hub.delivered.entry(client_id.to_string()).or_default();
        for request in &candidates {
            delivered.insert(request.lease_id.clone());
        }
    }
    candidates
}

pub(crate) fn mark_revocation_acked_in_hub(db: &crate::Database, client_id: &str, lease_id: &str) {
    let mut hubs = revocation_hubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let hub = hubs.entry(revocation_db_key(db)).or_default();
    hub.acked
        .entry(client_id.to_string())
        .or_default()
        .insert(lease_id.to_string());
}

#[derive(Debug, Clone)]
struct AcpPermissionOwner {
    connection_id: String,
    approval_id: String,
    session_id: String,
    tool_call_hash: String,
}

static ACP_PERMISSION_OWNERS: OnceLock<StdMutex<HashMap<(String, String), AcpPermissionOwner>>> =
    OnceLock::new();

fn acp_permission_owners() -> &'static StdMutex<HashMap<(String, String), AcpPermissionOwner>> {
    ACP_PERMISSION_OWNERS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn acp_option_id(option: &serde_json::Value) -> Option<String> {
    option
        .get("optionId")
        .or_else(|| option.get("option_id"))
        .or_else(|| option.get("id"))
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
}

fn acp_option_kind(option: &serde_json::Value) -> String {
    option
        .get("kind")
        .or_else(|| option.get("type"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn acp_option_is_forbidden(option: &serde_json::Value) -> bool {
    let kind = acp_option_kind(option);
    kind.contains("allow_always") || kind.contains("always") || kind.contains("persistent")
}

fn acp_option_is_allow_once(option: &serde_json::Value) -> bool {
    let kind = acp_option_kind(option);
    kind == "allow_once" || kind.ends_with("_allow_once")
}

/// Persist one pending `acp_permission` approval for the exact live session
/// that emitted the request, and record its ownership for one-shot routing.
#[allow(clippy::too_many_arguments)]
fn persist_inbound_acp_permission_request(
    db: &Arc<crate::Database>,
    connection_id: &str,
    client_id: &str,
    run_id: String,
    provider_instance_id: String,
    session_id: String,
    rpc_request_id: String,
    tool_call_hash: String,
    options: Vec<serde_json::Value>,
    requested_option_id: Option<String>,
    attempt_fence: Option<String>,
    expires_at_unix_secs: Option<i64>,
) {
    let attempt_fence = attempt_fence.as_deref().unwrap_or("");
    let _ = attempt_fence;
    if run_id.trim().is_empty()
        || session_id.trim().is_empty()
        || rpc_request_id.trim().is_empty()
        || tool_call_hash.len() != 64
        || !tool_call_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        tracing::warn!(
            client_id,
            "rejected invalid streaming ACP permission request"
        );
        return;
    }
    if options.is_empty() {
        tracing::warn!(
            client_id,
            "rejected ACP permission request with empty options"
        );
        return;
    }
    let Some(selected) = requested_option_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        tracing::warn!(
            client_id,
            "rejected ACP permission request without requested option id"
        );
        return;
    };
    let Some(option) = options
        .iter()
        .find(|option| acp_option_id(option).as_deref() == Some(selected))
    else {
        tracing::warn!(
            client_id,
            "rejected ACP permission request with unverified option id"
        );
        return;
    };
    let option_kind = acp_option_kind(option);
    if acp_option_is_forbidden(option)
        || option_kind != "allow_once"
        || !acp_option_is_allow_once(option)
    {
        tracing::warn!(
            client_id,
            "rejected ACP permission request with non-one-shot or unknown option kind"
        );
        return;
    }
    let option_id = selected.to_string();
    if provider_instance_id.trim().is_empty() {
        tracing::warn!(
            client_id,
            "rejected ACP permission request without provider identity"
        );
        return;
    }
    let Ok(Some((agent_task_id, agent_task_attempt_id, authoritative_fence, run_deadline_secs))) =
        db.control_plane_acp_run_binding(&run_id)
    else {
        tracing::warn!(
            client_id,
            "rejected ACP permission request for unknown or terminal coding run"
        );
        return;
    };
    let now_secs = chrono::Utc::now().timestamp();
    if now_secs >= run_deadline_secs {
        tracing::warn!(client_id, "rejected expired ACP permission request");
        return;
    }
    let binding = AcpPermissionOriginBinding {
        run_id: run_id.clone(),
        provider_instance_id: provider_instance_id.trim().to_string(),
        session_id: session_id.clone(),
        rpc_request_id: rpc_request_id.clone(),
        tool_call_hash: tool_call_hash.clone(),
        option_id,
        attempt_fence: authoritative_fence,
    };
    let now_ms = now_secs.saturating_mul(1000);
    let runner_timeout = expires_at_unix_secs
        .map(|expires| expires.saturating_sub(now_secs))
        .unwrap_or(900);
    let timeout_secs = runner_timeout
        .min(run_deadline_secs.saturating_sub(now_secs))
        .min(900)
        .max(1);
    let expires_at = now_secs.saturating_add(timeout_secs);
    let Ok(binding_hash) = webcodex_core::control_plane::acp_permission_binding_sha256(&binding)
    else {
        return;
    };
    let input = crate::db::NewOriginApproval {
        requester_principal: client_id.to_string(),
        project: None,
        tool_name: "acp_permission".to_string(),
        risk_class: HighRiskClass::ExternalAccountWrite,
        action_summary: format!(
            "ACP permission request for run {} session {} rpc {}",
            run_id, session_id, rpc_request_id
        ),
        execution_binding_hash: binding_hash,
        policy_epoch: 0,
        workflow_session_id: None,
        agent_task_id: Some(agent_task_id),
        agent_task_attempt_id: Some(agent_task_attempt_id),
        control_plan_id: None,
        expires_at,
    };
    let owner_key = (run_id.clone(), rpc_request_id.clone());
    if acp_permission_owners()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&owner_key)
        .is_some_and(|owner| owner.connection_id != connection_id)
    {
        tracing::warn!(
            client_id,
            "rejected cross-connection ACP permission owner overwrite"
        );
        return;
    }
    let stored = match db.create_acp_permission_approval(
        &input,
        &binding,
        timeout_secs,
        Some(run_deadline_secs),
        now_secs,
    ) {
        Ok(stored) => stored,
        Err(error) => {
            tracing::warn!(client_id, %error, "failed to persist ACP permission approval");
            return;
        }
    };
    let approval_id = stored.record.approval_id;
    {
        let mut owners = acp_permission_owners()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if owners
            .get(&owner_key)
            .is_some_and(|owner| owner.connection_id != connection_id)
        {
            let _ = db.expire_control_plane_acp_approval_for_session_loss(&approval_id, now_secs);
            tracing::warn!(
                client_id,
                "rejected concurrent cross-connection ACP permission owner overwrite"
            );
            return;
        }
        owners.insert(
            owner_key,
            AcpPermissionOwner {
                connection_id: connection_id.to_string(),
                approval_id: approval_id.clone(),
                session_id,
                tool_call_hash,
            },
        );
    }
    if let Err(error) = db.set_control_plane_coding_run_waiting_permission(&run_id, now_ms) {
        tracing::warn!(client_id, %error, "failed to project ACP waiting_permission run state");
    }
    if let Some((task_id, _attempt_id)) = db.control_plane_coding_run_owner(&run_id).ok().flatten()
    {
        if let Some(runtime) = crate::control_plane::active_runtime() {
            runtime.emit_task_projection(&task_id, now_ms);
        }
    }
    if let Some(runtime) = crate::control_plane::active_runtime() {
        let owner = runtime.approval_owner_principal(&approval_id);
        runtime.emit_approval_changed(&approval_id, "acp_permission", owner);
    }
    tracing::debug!(client_id, approval_id = %approval_id, "persisted ACP permission request");
}

/// Check that the exact owning live streaming Runner session is still connected.
pub(crate) fn acp_permission_decision_session_live(
    approval_id: &str,
    binding: &AcpPermissionOriginBinding,
) -> bool {
    let owners = acp_permission_owners()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(owner) = owners.get(&(binding.run_id.clone(), binding.rpc_request_id.clone())) else {
        return false;
    };
    if owner.approval_id != approval_id
        || owner.session_id != binding.session_id
        || owner.tool_call_hash != binding.tool_call_hash
    {
        return false;
    }
    control_channels()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&owner.connection_id)
        .is_some_and(|sender| !sender.is_closed())
}

/// Route one operator decision ONLY to the exact connected Runner session that
/// owns the request. Missing/disconnected owners expire the pending approval
/// fail-closed so a late approval can never retarget another session.
pub(crate) fn route_acp_permission_decision(
    db: Option<&Arc<crate::Database>>,
    approval_id: &str,
    binding: &AcpPermissionOriginBinding,
    decision: &str,
) -> usize {
    let key = (binding.run_id.clone(), binding.rpc_request_id.clone());
    if decision != "allow_once" && decision != "deny_once" {
        let owner = acp_permission_owners()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&key);
        if owner.is_some() {
            expire_missing_acp_owner(db, approval_id);
        }
        return 0;
    }
    if binding
        .option_id
        .trim()
        .eq_ignore_ascii_case("allow_always")
    {
        let owner = acp_permission_owners()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&key);
        if owner.is_some() {
            expire_missing_acp_owner(db, approval_id);
        }
        return 0;
    }
    let owner = acp_permission_owners()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&key);
    let Some(owner) = owner else {
        expire_missing_acp_owner(db, approval_id);
        return 0;
    };
    if owner.approval_id != approval_id
        || owner.session_id != binding.session_id
        || owner.tool_call_hash != binding.tool_call_hash
    {
        expire_missing_acp_owner(db, approval_id);
        return 0;
    }
    let sender = control_channels()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&owner.connection_id)
        .filter(|sender| !sender.is_closed())
        .cloned();
    let Some(sender) = sender else {
        expire_missing_acp_owner(db, approval_id);
        return 0;
    };
    let envelope = RunnerEnvelope::AcpPermissionDecision {
        run_id: binding.run_id.clone(),
        session_id: binding.session_id.clone(),
        rpc_request_id: binding.rpc_request_id.clone(),
        tool_call_hash: binding.tool_call_hash.clone(),
        decision: decision.to_string(),
        option_id: Some(binding.option_id.clone()),
    };
    if sender.try_send(envelope).is_ok() {
        1
    } else {
        expire_missing_acp_owner(db, approval_id);
        0
    }
}

fn expire_missing_acp_owner(db: Option<&Arc<crate::Database>>, approval_id: &str) {
    let Some(db) = db else {
        return;
    };
    let now_secs = chrono::Utc::now().timestamp();
    let expired = db
        .expire_control_plane_acp_approval_for_session_loss(approval_id, now_secs)
        .unwrap_or(false);
    if expired {
        if let Some(runtime) = crate::control_plane::active_runtime() {
            runtime.wake_scheduler();
            runtime.emit_approval_changed(
                approval_id,
                "acp_permission",
                runtime.approval_owner_principal(approval_id),
            );
        }
    }
}

fn expire_acp_permissions_for_disconnected_connection(
    db: Option<&Arc<crate::Database>>,
    connection_id: &str,
) {
    let removed = {
        let mut owners = acp_permission_owners()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let keys: Vec<(String, String)> = owners
            .iter()
            .filter(|(_, owner)| owner.connection_id == connection_id)
            .map(|(key, _)| key.clone())
            .collect();
        let mut removed = Vec::new();
        for key in keys {
            if let Some(owner) = owners.remove(&key) {
                removed.push(owner.approval_id);
            }
        }
        removed
    };
    if removed.is_empty() {
        return;
    }
    let now_secs = chrono::Utc::now().timestamp();
    let mut expired_any = false;
    if let Some(db) = db {
        for approval_id in removed {
            if db
                .expire_control_plane_acp_approval_for_session_loss(&approval_id, now_secs)
                .unwrap_or(false)
            {
                expired_any = true;
                if let Some(runtime) = crate::control_plane::active_runtime() {
                    runtime.emit_approval_changed(
                        &approval_id,
                        "acp_permission",
                        runtime.approval_owner_principal(&approval_id),
                    );
                }
            }
        }
    }
    if expired_any {
        if let Some(runtime) = crate::control_plane::active_runtime() {
            runtime.wake_scheduler();
        }
    }
}

/// Server shutdown sweep: expire every still-owned pending ACP approval so a
/// late operator decision after shutdown/restart always fails closed.
pub(crate) fn sweep_acp_permission_owners_for_shutdown(db: Option<&Arc<crate::Database>>) {
    let removed: Vec<String> = {
        let mut owners = acp_permission_owners()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        owners.drain().map(|(_, owner)| owner.approval_id).collect()
    };
    if removed.is_empty() {
        return;
    }
    let now_secs = chrono::Utc::now().timestamp();
    if let Some(db) = db {
        for approval_id in removed {
            if db
                .expire_control_plane_acp_approval_for_session_loss(&approval_id, now_secs)
                .unwrap_or(false)
            {
                if let Some(runtime) = crate::control_plane::active_runtime() {
                    runtime.emit_approval_changed(
                        &approval_id,
                        "acp_permission",
                        runtime.approval_owner_principal(&approval_id),
                    );
                }
            }
        }
    }
}

fn control_channels() -> &'static StdMutex<HashMap<String, mpsc::Sender<RunnerEnvelope>>> {
    RUNNER_CONTROL_CHANNELS.get_or_init(|| StdMutex::new(HashMap::new()))
}

/// Register the live outbound channel for one connected streaming Runner.
/// Shared by WebSocket and QUIC sessions in this Server process.
pub(crate) fn register_control_channel(connection_id: &str, tx: mpsc::Sender<RunnerEnvelope>) {
    control_channels()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(connection_id.to_string(), tx);
}

pub(crate) fn unregister_control_channel(connection_id: &str) {
    control_channels()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(connection_id);
}

/// Best-effort real-time push of one control envelope to every connected
/// streaming Runner session. Returns the number of sessions that accepted it.
/// A saturated or closed channel leaves the durable revocation un-acked for
/// reconnect delivery.
pub(crate) fn broadcast_control_envelope(envelope: &RunnerEnvelope) -> usize {
    let senders = {
        let mut channels = control_channels()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut senders = Vec::with_capacity(channels.len());
        let mut closed = Vec::new();
        for (connection_id, sender) in channels.iter() {
            if sender.is_closed() {
                closed.push(connection_id.clone());
            } else {
                senders.push(sender.clone());
            }
        }
        for connection_id in closed {
            channels.remove(&connection_id);
        }
        senders
    };
    let mut delivered = 0usize;
    for sender in senders {
        if sender.try_send(envelope.clone()).is_ok() {
            delivered += 1;
        }
    }
    delivered
}

#[cfg(test)]
pub(crate) async fn push_pending_revocations(
    db: &Arc<crate::Database>,
    out_tx: &mpsc::Sender<RunnerEnvelope>,
) -> usize {
    push_pending_revocations_for_client(db, "__legacy_stream_client__", out_tx).await
}

pub(crate) async fn push_pending_revocations_for_client(
    db: &Arc<crate::Database>,
    client_id: &str,
    out_tx: &mpsc::Sender<RunnerEnvelope>,
) -> usize {
    let requests = pending_revocations_for_stream(db, client_id);
    let mut delivered = 0usize;
    for request in requests {
        let envelope = RunnerEnvelope::RevokeSecretLease { request };
        if out_tx.send(envelope).await.is_ok() {
            delivered += 1;
        } else {
            break;
        }
    }
    delivered
}

/// Attach the Server-derived execution security context for the request's
/// canonical runtime project and exact operation lease target.
pub(crate) fn attach_execution_security_context(
    db: &Arc<crate::Database>,
    request: &mut RunnerRequest,
) {
    if request.security_context.is_some() {
        return;
    }
    let lease_target = request.execution_lease_target();
    let context_project = request
        .job_context
        .as_ref()
        .and_then(|context| context.runtime_project_id.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let project = lease_target
        .as_ref()
        .and_then(|target| target.project.clone())
        .or(context_project);
    let policy = project
        .as_deref()
        .and_then(|project| db.get_project_security_policy(project).ok().flatten());
    let now = chrono::Utc::now().timestamp();
    let lease = lease_target.as_ref().and_then(|target| {
        let leases = match project.as_deref() {
            Some(project) => db.list_secret_leases(Some(project), 100),
            None => db.list_secret_leases(None, 100),
        }
        .ok()?;
        leases.into_iter().find_map(|lease| {
            if lease.status_at(now) != webcodex_core::security_plane::SecretLeaseStatus::Active
                || lease.target_kind != target.kind
                || lease.target_id != target.target_id
            {
                return None;
            }
            if let Some(expected_project) = target.project.as_deref() {
                if lease.project.as_deref() != Some(expected_project) {
                    return None;
                }
            }
            Some(webcodex_core::security_plane::OpaqueSecretLeaseRef {
                lease_id: lease.lease_id,
                secret_ref: lease.secret_ref,
                target_kind: lease.target_kind,
                target_id: lease.target_id,
                project: lease.project,
                expires_at: lease.expires_at,
                binding_digest: lease.binding_digest,
            })
        })
    });
    if policy.is_none() && lease.is_none() {
        return;
    }
    request.security_context = Some(ExecutionSecurityContext {
        sandbox_override: policy.as_ref().and_then(|policy| policy.sandbox_override),
        egress_policy: policy.as_ref().map(|policy| policy.egress_policy.clone()),
        secret_lease: lease,
    });
}

/// Channel capacity for outgoing envelopes (requests + pongs). Provides
/// backpressure if the Runner reads slowly. Shared by both transports.
pub(crate) const OUTGOING_CHANNEL_CAPACITY: usize = 64;

/// Bound post-session joins for the request pump and transport writer.
const STREAM_TASK_JOIN_TIMEOUT: Duration = Duration::from_secs(1);

/// Transport writer completion without retaining an unsent envelope or error body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriterExit {
    ChannelClosed,
    TransportFailed,
}

/// Request-pump completion without retaining a registry error or request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PumpExit {
    /// The shared writer feed has closed as part of session teardown.
    ChannelClosed,
    /// This concrete connection no longer owns the active registry lease.
    LeaseLost,
    /// The registry rejected the pump for another bounded internal reason.
    RegistryFailed,
}

/// Error from [`register_session_prelude`]: the Runner transport boundary
/// rejected the register. Both variants surface to the wire as the
/// `register_forbidden` error code; they are distinguished only so the caller
/// can log which gate failed.
#[derive(Debug)]
pub(crate) enum RegisterPreludeError {
    /// `require_runner_transport_scope` rejected the caller (wrong scope / not a
    /// bootstrap or agent token).
    ForbiddenScope(String),
    /// `enforce_register_owner` rejected the client_id/owner binding.
    ForbiddenOwner(String),
}

impl RegisterPreludeError {
    /// Wire error code shared by both prelude gates.
    pub(crate) const CODE: &'static str = "register_forbidden";

    /// The human-readable message to send to the Runner.
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::ForbiddenScope(m) | Self::ForbiddenOwner(m) => m,
        }
    }
}

/// Enforce the Runner transport boundary shared by the WebSocket and QUIC
/// register handlers, and resolve the effective owner onto `register_payload`.
///
/// This is the transport-neutral half of registration: it mirrors the polling
/// register handler's checks — bootstrap may register any owner, an agent
/// token may register only when its `allowed_client_id` matches and its owner
/// matches the requested owner (or fills it in when absent), a direct shared
/// key registers into its hash group with no trusted owner, and other user
/// tokens are rejected. It stops **before** any wire I/O: on failure it returns
/// the reason and lets the caller send its transport-specific error envelope
/// and log the cause. On success `register_payload.owner` is set to the
/// effective owner and the caller proceeds to mutate the registry.
pub(crate) fn register_session_prelude(
    auth: Option<&AuthContext>,
    register_payload: &mut RunnerRegisterRequest,
) -> Result<(), RegisterPreludeError> {
    if let Err(e) = require_runner_transport_scope(auth, SCOPE_AGENT_REGISTER) {
        return Err(RegisterPreludeError::ForbiddenScope(e));
    }
    if let Err(e) = enforce_register_owner(
        auth,
        &register_payload.client_id,
        register_payload.owner.as_deref(),
    ) {
        return Err(RegisterPreludeError::ForbiddenOwner(e));
    }
    register_payload.owner = effective_register_owner(auth, register_payload.owner.as_deref());
    Ok(())
}

/// Outcome of a single inbound read on the shared reader loop.
#[derive(Debug)]
pub(crate) enum RecvOutcome {
    /// A decoded envelope ready to dispatch.
    Envelope(RunnerEnvelope),
    /// A frame was consumed but yielded no envelope (e.g. a non-text
    /// WebSocket frame, or a malformed envelope that was logged and skipped).
    /// The reader loop continues.
    Skip,
    /// The peer closed the connection or a fatal read error occurred. The
    /// transport logs the cause itself; the reader loop stops.
    Closed,
}

/// Transport-neutral inbound reader. Implementations wrap a WebSocket
/// `StreamExt` stream or a QUIC `RecvStream` and translate wire reads into
/// [`RecvOutcome`]s, logging transport-specific errors themselves.
pub(crate) trait RunnerReader {
    async fn recv(&mut self) -> RecvOutcome;
}

/// Shared session context handed to [`run_runner_session`] after a transport
/// has authenticated, registered, and acknowledged the Runner.
pub(crate) struct SessionContext<'a> {
    pub(crate) registry: &'a Arc<RunnerRegistry>,
    pub(crate) client_id: &'a str,
    pub(crate) runner_instance_id: &'a str,
    pub(crate) connection_id: &'a str,
    pub(crate) notify: Arc<Notify>,
    /// Exact process-local cancellation lease for this streaming connection.
    /// Successful replacement signals it only after the new connection commits.
    pub(crate) cancel: watch::Receiver<bool>,
    /// Canonical closed transport label. Streaming sessions use WebSocket or QUIC.
    pub(crate) transport: RunnerTransport,
}

/// Drive the post-register session to completion: request pump, reader-loop,
/// replacement cancellation, writer health, and bounded teardown.
///
/// The caller owns the transport-specific **writer task** (`writer_task`),
/// which drains `out_tx` (an `RunnerEnvelope` mpsc) onto the wire. This function
/// owns the connection-scoped **request pump** and directly observes its task,
/// the reader, the writer, and the exact replacement-cancellation lease. A
/// silent pump exit therefore cannot leave a pending reader/writer registered
/// as a zombie session.
#[cfg(test)]
pub(crate) async fn run_runner_session(
    ctx: SessionContext<'_>,
    out_tx: mpsc::Sender<RunnerEnvelope>,
    reader: impl RunnerReader,
    writer_task: JoinHandle<WriterExit>,
) {
    run_runner_session_with_db(ctx, out_tx, reader, writer_task, None).await;
}

pub(crate) async fn run_runner_session_with_db(
    ctx: SessionContext<'_>,
    out_tx: mpsc::Sender<RunnerEnvelope>,
    reader: impl RunnerReader,
    writer_task: JoinHandle<WriterExit>,
    db: Option<Arc<crate::Database>>,
) {
    register_control_channel(ctx.connection_id, out_tx.clone());
    if let Some(db) = db.as_ref() {
        push_pending_revocations_for_client(db, ctx.client_id, &out_tx).await;
    }
    let pump_task = spawn_request_pump(&ctx, out_tx.clone(), db.clone());
    run_runner_session_with_pump(ctx, out_tx, reader, writer_task, pump_task, db).await;
}

fn classify_pump_poll_error(error: &str) -> PumpExit {
    if error.contains("transport connection is no longer active")
        || error.contains("no longer the active instance")
    {
        PumpExit::LeaseLost
    } else {
        PumpExit::RegistryFailed
    }
}

fn spawn_request_pump(
    ctx: &SessionContext<'_>,
    pump_tx: mpsc::Sender<RunnerEnvelope>,
    db: Option<Arc<crate::Database>>,
) -> JoinHandle<PumpExit> {
    let pump_registry = Arc::clone(ctx.registry);
    let pump_client_id = ctx.client_id.to_string();
    let pump_instance_id = ctx.runner_instance_id.to_string();
    let pump_connection_id = ctx.connection_id.to_string();
    let pump_notify = Arc::clone(&ctx.notify);
    let pump_transport = ctx.transport;
    tokio::spawn(async move {
        loop {
            // Create the notified future before polling so an enqueue that
            // happens while poll returns None is not missed.
            let notified = pump_notify.notified();
            let poll_req = RunnerPollRequest {
                client_id: pump_client_id.clone(),
                runner_instance_id: pump_instance_id.clone(),
            };
            match pump_registry
                .poll_for_connection(poll_req, &pump_connection_id)
                .await
            {
                Ok(Some(mut request)) => {
                    if let Some(db) = db.as_ref() {
                        attach_execution_security_context(db, &mut request);
                    }
                    // Preserve the canonical awaited-send ordering semantics.
                    // SendError payloads are never logged because requests can
                    // contain command/stdin data.
                    let send_started = Instant::now();
                    if pump_tx
                        .send(RunnerEnvelope::Request { request })
                        .await
                        .is_err()
                    {
                        crate::runner_http::observe_server_stream_outgoing_channel(
                            pump_transport,
                            "request",
                            None,
                            false,
                            RunnerStreamMetricOutcome::Closed,
                        );
                        return PumpExit::ChannelClosed;
                    }
                    crate::runner_http::observe_server_stream_outgoing_channel(
                        pump_transport,
                        "request",
                        Some(send_started.elapsed()),
                        false,
                        RunnerStreamMetricOutcome::Success,
                    );
                }
                Ok(None) => notified.await,
                Err(error) => return classify_pump_poll_error(&error),
            }
        }
    })
}

async fn run_runner_session_with_pump(
    ctx: SessionContext<'_>,
    out_tx: mpsc::Sender<RunnerEnvelope>,
    mut reader: impl RunnerReader,
    writer_task: JoinHandle<WriterExit>,
    pump_task: JoinHandle<PumpExit>,
    db: Option<Arc<crate::Database>>,
) {
    let SessionContext {
        registry,
        client_id,
        runner_instance_id,
        connection_id,
        notify: _,
        mut cancel,
        transport,
    } = ctx;
    let transport_label = transport.as_str();

    let mut pump_task = pump_task;
    let mut writer_task = writer_task;
    let mut pump_observed = false;
    let mut writer_observed = false;

    loop {
        tokio::select! {
            pump = &mut pump_task => {
                pump_observed = true;
                let reason_code = match pump {
                    Ok(PumpExit::ChannelClosed) => "pump_channel_closed",
                    Ok(PumpExit::LeaseLost) => "pump_lease_lost",
                    Ok(PumpExit::RegistryFailed) => "pump_registry_failed",
                    Err(error) if error.is_panic() => "pump_task_panicked",
                    Err(_) => "pump_task_cancelled",
                };
                tracing::debug!(
                    client_id = client_id,
                    reason_code,
                    "runner {} request pump ended; terminating session",
                    transport_label
                );
                break;
            }
            writer = &mut writer_task => {
                writer_observed = true;
                let reason_code = match writer {
                    Ok(WriterExit::ChannelClosed) => "writer_channel_closed",
                    Ok(WriterExit::TransportFailed) => "writer_transport_failed",
                    Err(error) if error.is_panic() => "writer_task_panicked",
                    Err(_) => "writer_task_cancelled",
                };
                tracing::debug!(
                    client_id = client_id,
                    reason_code,
                    "runner {} writer ended; terminating session",
                    transport_label
                );
                break;
            }
            cancellation = cancel.changed() => {
                if cancellation.is_ok() && !*cancel.borrow() {
                    continue;
                }
                let reason_code = if cancellation.is_ok() {
                    "connection_replaced"
                } else {
                    "connection_cancel_channel_closed"
                };
                tracing::debug!(
                    client_id = client_id,
                    reason_code,
                    "runner {} session cancellation observed; terminating session",
                    transport_label
                );
                break;
            }
            received = reader.recv() => {
                match received {
                    RecvOutcome::Envelope(env) => {
                        let is_goodbye = matches!(&env, RunnerEnvelope::Goodbye { .. });
                        dispatch_inbound(
                            env,
                            registry,
                            client_id,
                            runner_instance_id,
                            connection_id,
                            &out_tx,
                            transport,
                            db.as_ref(),
                        )
                        .await;
                        if is_goodbye {
                            break;
                        }
                    }
                    RecvOutcome::Skip => continue,
                    RecvOutcome::Closed => break,
                }
            }
        }
    }

    // Unified bounded teardown. An unobserved pump is aborted and joined before
    // the writer feed is dropped, ensuring its Sender clone cannot orphan the
    // writer. Exact connection reconciliation keeps every stale-A exit harmless
    // after a successful replacement has already committed B.
    if !pump_observed {
        pump_task.abort();
        match tokio::time::timeout(STREAM_TASK_JOIN_TIMEOUT, &mut pump_task).await {
            Ok(Ok(_)) | Ok(Err(_)) => {}
            Err(_) => {
                tracing::debug!(
                    client_id = client_id,
                    reason_code = "pump_join_timeout",
                    "runner {} request pump join timed out after abort",
                    transport_label
                );
            }
        }
    }

    unregister_control_channel(connection_id);
    expire_acp_permissions_for_disconnected_connection(db.as_ref(), connection_id);
    drop(out_tx);
    if !writer_observed {
        match tokio::time::timeout(STREAM_TASK_JOIN_TIMEOUT, &mut writer_task).await {
            Ok(Ok(WriterExit::ChannelClosed)) => {}
            Ok(Ok(WriterExit::TransportFailed)) => {
                tracing::debug!(
                    client_id = client_id,
                    reason_code = "writer_transport_failed_during_teardown",
                    "runner {} writer failed during teardown",
                    transport_label
                );
            }
            Ok(Err(error)) => {
                let reason_code = if error.is_panic() {
                    "writer_task_panicked_during_teardown"
                } else {
                    "writer_task_cancelled_during_teardown"
                };
                tracing::debug!(
                    client_id = client_id,
                    reason_code,
                    "runner {} writer join failed during teardown",
                    transport_label
                );
            }
            Err(_) => {
                tracing::debug!(
                    client_id = client_id,
                    reason_code = "writer_join_timeout",
                    "runner {} writer join timed out; aborting writer",
                    transport_label
                );
                writer_task.abort();
            }
        }
    }
    registry
        .reconcile_disconnect_for_connection(client_id, runner_instance_id, connection_id)
        .await;
    crate::runner_http::observe_server_stream_disconnect(transport);
}

/// Dispatch one inbound envelope into the connection-scoped registry lease.
async fn dispatch_inbound(
    env: RunnerEnvelope,
    registry: &Arc<RunnerRegistry>,
    client_id: &str,
    runner_instance_id: &str,
    connection_id: &str,
    out_tx: &mpsc::Sender<RunnerEnvelope>,
    transport: RunnerTransport,
    db: Option<&Arc<crate::Database>>,
) {
    let envelope_kind = env.kind();
    let transport_label = transport.as_str();
    crate::runner_http::observe_server_stream_incoming_envelope(transport, envelope_kind);
    match env {
        RunnerEnvelope::Result { payload } => {
            let processing_started = Instant::now();
            if payload.result.client_id != client_id
                || payload.result.runner_instance_id != runner_instance_id
            {
                crate::runner_http::observe_server_stream_ingress_processing(
                    transport,
                    "result",
                    processing_started.elapsed(),
                    RunnerStreamMetricOutcome::Rejected,
                );
                tracing::warn!(
                    client_id = client_id,
                    "runner {} result rejected: envelope identity does not match registered connection",
                    transport_label
                );
                return;
            }
            // `complete_for_connection` refreshes `last_seen` internally only
            // when this connection still holds the lease; a late result on a
            // stale same-instance connection is still applied but does not
            // revive the new connection's liveness.
            let outcome = match registry
                .complete_for_connection(payload, connection_id)
                .await
            {
                Ok(()) => RunnerStreamMetricOutcome::Success,
                Err(e) => {
                    tracing::warn!(
                        client_id = client_id,
                        error = %e,
                        "runner {} result rejected",
                        transport_label
                    );
                    RunnerStreamMetricOutcome::Rejected
                }
            };
            crate::runner_http::observe_server_stream_ingress_processing(
                transport,
                "result",
                processing_started.elapsed(),
                outcome,
            );
        }
        RunnerEnvelope::PersistentShellResult { payload } => {
            let processing_started = Instant::now();
            if payload.client_id != client_id || payload.runner_instance_id != runner_instance_id {
                crate::runner_http::observe_server_stream_ingress_processing(
                    transport,
                    "persistent_shell_result",
                    processing_started.elapsed(),
                    RunnerStreamMetricOutcome::Rejected,
                );
                tracing::warn!(
                    client_id = client_id,
                    "runner {} persistent shell result rejected: envelope identity does not match registered connection",
                    transport_label
                );
                return;
            }
            let outcome = match registry
                .complete_persistent_shell_for_connection(payload, connection_id)
                .await
            {
                Ok(()) => RunnerStreamMetricOutcome::Success,
                Err(e) => {
                    tracing::warn!(
                        client_id = client_id,
                        error = %e,
                        "runner {} persistent shell result rejected",
                        transport_label
                    );
                    RunnerStreamMetricOutcome::Rejected
                }
            };
            crate::runner_http::observe_server_stream_ingress_processing(
                transport,
                "persistent_shell_result",
                processing_started.elapsed(),
                outcome,
            );
        }
        RunnerEnvelope::JobUpdate { payload } => {
            let processing_started = Instant::now();
            if payload.client_id != client_id || payload.runner_instance_id != runner_instance_id {
                crate::runner_http::observe_server_stream_ingress_processing(
                    transport,
                    "job_update",
                    processing_started.elapsed(),
                    RunnerStreamMetricOutcome::Rejected,
                );
                tracing::warn!(
                    client_id = client_id,
                    "runner {} job_update rejected: envelope identity does not match registered connection",
                    transport_label
                );
                return;
            }
            let outcome = match registry
                .update_job_for_connection(payload, connection_id)
                .await
            {
                Ok(_) => RunnerStreamMetricOutcome::Success,
                Err(e) => {
                    tracing::warn!(
                        client_id = client_id,
                        error = %e,
                        "runner {} job_update rejected",
                        transport_label
                    );
                    RunnerStreamMetricOutcome::Rejected
                }
            };
            crate::runner_http::observe_server_stream_ingress_processing(
                transport,
                "job_update",
                processing_started.elapsed(),
                outcome,
            );
        }
        RunnerEnvelope::Ping { ts } => {
            // Keepalive: refresh liveness before replying so an idle Runner (no
            // pending requests) is not aged out of the online window. Without
            // this touch a connected-but-idle Runner decays to "stale" even
            // though its socket is healthy.
            if let Err(e) = registry
                .touch_runner_for_connection(client_id, runner_instance_id, connection_id)
                .await
            {
                tracing::warn!(
                    client_id = client_id,
                    error = %e,
                    "runner {} ping liveness touch failed",
                    transport_label
                );
            }
            // Pong is best-effort: never block the reader if the outbound
            // channel is full (a slow Runner must not stall inbound processing).
            // try_send drops the pong when saturated; the Runner treats a
            // missing pong as a soft liveness signal, not a fatal error.
            match out_tx.try_send(RunnerEnvelope::Pong { ts }) {
                Ok(()) => crate::runner_http::observe_server_stream_outgoing_channel(
                    transport,
                    "pong",
                    None,
                    false,
                    RunnerStreamMetricOutcome::Success,
                ),
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    crate::runner_http::observe_server_stream_outgoing_channel(
                        transport,
                        "pong",
                        None,
                        true,
                        RunnerStreamMetricOutcome::Backpressure,
                    );
                    tracing::debug!(
                        client_id = client_id,
                        reason = "full",
                        "runner {} pong send dropped",
                        transport_label
                    );
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    crate::runner_http::observe_server_stream_outgoing_channel(
                        transport,
                        "pong",
                        None,
                        false,
                        RunnerStreamMetricOutcome::Closed,
                    );
                    tracing::debug!(
                        client_id = client_id,
                        reason = "closed",
                        "runner {} pong send dropped",
                        transport_label
                    );
                }
            }
        }
        RunnerEnvelope::Pong { .. } => {
            // Pong is a normal keepalive response. The server does not
            // currently originate Pings, but a Pong must still count as live
            // traffic so the client does not decay to stale, and must never be
            // treated as an unexpected envelope.
            if let Err(e) = registry
                .touch_runner_for_connection(client_id, runner_instance_id, connection_id)
                .await
            {
                tracing::debug!(
                    client_id = client_id,
                    error = %e,
                    "runner {} pong liveness touch failed",
                    transport_label
                );
            }
        }
        RunnerEnvelope::RuntimeMetadata {
            file_access,
            job_capacity,
            tool_providers,
            mcp_gateway_providers,
            computer_session_availability,
            computer_control_epoch,
        } => {
            let _ = registry
                .update_computer_control_epoch(
                    client_id,
                    runner_instance_id,
                    Some(connection_id),
                    computer_control_epoch,
                )
                .await;
            let _ = registry
                .update_job_capacity(
                    client_id,
                    runner_instance_id,
                    Some(connection_id),
                    job_capacity,
                )
                .await;
            if let Err(error) = registry
                .update_runtime_metadata(
                    client_id,
                    runner_instance_id,
                    Some(connection_id),
                    file_access,
                    Some(tool_providers),
                    mcp_gateway_providers,
                )
                .await
            {
                tracing::warn!(%client_id, %error, "Runner runtime metadata update rejected");
            }
            let _ = registry
                .update_computer_session_availability(
                    client_id,
                    runner_instance_id,
                    Some(connection_id),
                    computer_session_availability,
                )
                .await;
        }
        RunnerEnvelope::ProjectInventoryPage { page } => {
            match registry
                .apply_project_inventory_page_for_connection(
                    client_id,
                    runner_instance_id,
                    connection_id,
                    page,
                )
                .await
            {
                Ok(status) => {
                    // Bounded best-effort acknowledgement. A full outbound
                    // channel must not make project inventory a liveness fence;
                    // the Runner can restart the snapshot on reconnect.
                    match out_tx.try_send(RunnerEnvelope::ProjectInventoryStatus { status }) {
                        Ok(()) => crate::runner_http::observe_server_stream_outgoing_channel(
                            transport,
                            "project_inventory_status",
                            None,
                            false,
                            RunnerStreamMetricOutcome::Success,
                        ),
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            crate::runner_http::observe_server_stream_outgoing_channel(
                                transport,
                                "project_inventory_status",
                                None,
                                true,
                                RunnerStreamMetricOutcome::Backpressure,
                            );
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                            crate::runner_http::observe_server_stream_outgoing_channel(
                                transport,
                                "project_inventory_status",
                                None,
                                false,
                                RunnerStreamMetricOutcome::Closed,
                            );
                        }
                    }
                }
                Err(error) => {
                    tracing::debug!(
                        client_id = client_id,
                        error = %error,
                        "runner project inventory page rejected by lease fence"
                    );
                }
            }
        }
        RunnerEnvelope::ProjectInventoryStatus { .. } => {
            // Server-to-Runner only; ignore if a peer reflects it.
        }
        RunnerEnvelope::RevokeSecretLeaseAck { ack } => {
            if matches!(
                ack.status,
                webcodex_core::security_plane::SecretLeaseStatus::Revoked
            ) {
                if let Some(db) = db {
                    if let Ok(Some(lease)) = db.get_secret_lease(&ack.lease_id) {
                        record_revocation_in_hub(
                            db,
                            RevokeSecretLeaseRequest {
                                lease_id: lease.lease_id,
                                target_kind: lease.target_kind,
                                target_id: lease.target_id,
                            },
                        );
                    }
                    mark_revocation_acked_in_hub(db, client_id, &ack.lease_id);
                    let now = chrono::Utc::now().timestamp();
                    match db.mark_secret_lease_revocation_acked(&ack.lease_id, now) {
                        Ok(true) => {
                            tracing::debug!(
                                client_id = client_id,
                                lease_id = %ack.lease_id,
                                retired_sessions = ack.retired_sessions,
                                "runner {} acknowledged secret lease revocation",
                                transport_label
                            );
                        }
                        Ok(false) => {
                            tracing::debug!(
                                client_id = client_id,
                                lease_id = %ack.lease_id,
                                "runner {} revocation ack was stale or already recorded",
                                transport_label
                            );
                        }
                        Err(error) => {
                            tracing::warn!(
                                client_id = client_id,
                                %error,
                                "failed to persist secret lease revocation ack"
                            );
                        }
                    }
                }
            }
        }
        RunnerEnvelope::AcpPermissionRequest {
            run_id,
            provider_instance_id,
            session_id,
            rpc_request_id,
            tool_call_hash,
            options,
            option_id,
            attempt_fence,
            expires_at_unix_secs,
        } => {
            if let Some(db) = db {
                persist_inbound_acp_permission_request(
                    db,
                    connection_id,
                    client_id,
                    run_id,
                    provider_instance_id,
                    session_id,
                    rpc_request_id,
                    tool_call_hash,
                    options,
                    option_id,
                    attempt_fence,
                    expires_at_unix_secs,
                );
            }
        }
        RunnerEnvelope::AcpPermissionDecision {
            run_id,
            rpc_request_id,
            decision,
            ..
        } => {
            // Runner -> Server expiry/cancel notification: expire the pending
            // approval and remove ownership so a late operator approve fails.
            if matches!(decision.as_str(), "expired" | "cancelled" | "deny_once") {
                let owner = {
                    let mut owners = acp_permission_owners()
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let key = (run_id, rpc_request_id);
                    if owners
                        .get(&key)
                        .is_some_and(|owner| owner.connection_id == connection_id)
                    {
                        owners.remove(&key)
                    } else {
                        None
                    }
                };
                if let Some(owner) = owner {
                    if let Some(db) = db {
                        let now_secs = chrono::Utc::now().timestamp();
                        if db
                            .expire_control_plane_acp_approval_for_session_loss(
                                &owner.approval_id,
                                now_secs,
                            )
                            .unwrap_or(false)
                        {
                            if let Some(runtime) = crate::control_plane::active_runtime() {
                                runtime.emit_approval_changed(
                                    &owner.approval_id,
                                    "acp_permission",
                                    runtime.approval_owner_principal(&owner.approval_id),
                                );
                            }
                        }
                    }
                }
            }
        }
        RunnerEnvelope::Goodbye { reason } => {
            tracing::debug!(
                client_id = client_id,
                reason = reason.as_deref().unwrap_or("unspecified"),
                "runner {} sent goodbye",
                transport_label
            );
            registry
                .reconcile_disconnect_for_connection(client_id, runner_instance_id, connection_id)
                .await;
        }
        RunnerEnvelope::Register { .. } => {
            // Ignore a redundant register mid-session.
        }
        other => {
            tracing::debug!(
                client_id = client_id,
                kind = other.kind(),
                "runner {} received unexpected envelope; ignoring",
                transport_label
            );
        }
    }
}

#[cfg(test)]
#[path = "runner_session_tests.rs"]
mod tests;
