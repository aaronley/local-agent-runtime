//! Local-operator-only security-plane administration API.
//!
//! Every route in this module is guarded by the strict
//! [`require_local_operator_request`] check: loopback peer, no forwarding
//! headers, distinct per-boot local operator session, explicit confirmation
//! header, and local/desktop origin when present.

use crate::auth::{
    get_config, get_db, require_local_operator_request, AuthContext, LocalOperatorError,
    LocalOperatorIdentity,
};
use crate::management_http::{parse_json, JsonApiError};
use crate::runner_http::RunnerRegistry;
use crate::Database;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use webcodex_core::security_plane::{ApprovalStatus, ProjectSecurityPolicy, SecretLeaseTargetKind};
use webcodex_environment::secret_vault::ProtectedSecretVault;

static VAULT_CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<ProtectedSecretVault>>>> = OnceLock::new();

fn zeroize_string(value: &mut String) {
    // SAFETY: `value` is exclusively borrowed and we only write valid zero
    // bytes before clearing the length.
    unsafe {
        for byte in value.as_bytes_mut() {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    value.clear();
}

type ApiResult = Result<Json<Value>, JsonApiError>;

fn operator_forbidden(error: LocalOperatorError) -> JsonApiError {
    JsonApiError::new(
        StatusCode::FORBIDDEN,
        format!("{}: {}", error.code(), error.detail()),
    )
}

struct OperatorRequest {
    identity: LocalOperatorIdentity,
    db: Arc<Database>,
    config: Arc<crate::Config>,
    runners: Option<Arc<RunnerRegistry>>,
}

fn guard(req: &Request, depot: &Depot) -> Result<OperatorRequest, JsonApiError> {
    let peer_ip = req.remote_addr().ip();
    let auth = depot.obtain::<AuthContext>().ok();
    let identity =
        require_local_operator_request(req, peer_ip, auth).map_err(operator_forbidden)?;
    let db = get_db(depot).ok_or_else(|| JsonApiError::internal("DB not available"))?;
    let config = get_config(depot).ok_or_else(|| JsonApiError::internal("config not available"))?;
    let runners = depot.obtain::<Arc<RunnerRegistry>>().ok().cloned();
    Ok(OperatorRequest {
        identity,
        db,
        config,
        runners,
    })
}

fn required_param(req: &Request, name: &str) -> Result<String, JsonApiError> {
    req.param::<String>(name)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| JsonApiError::bad_request(format!("missing path parameter: {name}")))
}

/// Mirrors the store's shared project-identifier bounds: 1..=256 printable
/// non-control bytes after trimming.
fn is_valid_project_identifier(project: &str) -> bool {
    let project = project.trim();
    !project.is_empty()
        && project.len() <= 256
        && !project.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
}

fn validate_project_identifier(project: &str) -> Result<(), JsonApiError> {
    if is_valid_project_identifier(project) {
        Ok(())
    } else {
        Err(JsonApiError::bad_request(
            "invalid project identifier: must be 1..=256 printable non-control bytes",
        ))
    }
}

fn validate_optional_project_identifier(project: Option<&str>) -> Result<(), JsonApiError> {
    match project.map(str::trim).filter(|value| !value.is_empty()) {
        Some(project) => validate_project_identifier(project),
        None => Ok(()),
    }
}

fn vault_for(config: &crate::Config) -> Result<Arc<ProtectedSecretVault>, JsonApiError> {
    let path = config.data_dir.join("secret-vault.v1.json");
    let cache = VAULT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(vault) = guard.get(&path) {
            return Ok(Arc::clone(vault));
        }
    }
    let vault = ProtectedSecretVault::open(&path)
        .map_err(|error| JsonApiError::internal(format!("secret vault error: {error}")))?;
    let mut guard = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let shared = guard.entry(path).or_insert_with(|| Arc::new(vault));
    Ok(Arc::clone(shared))
}

#[derive(Debug, Serialize, Deserialize)]
struct SecretWriteRequest {
    value: String,
}

#[derive(Debug, Deserialize)]
struct SecretLeaseCreateRequest {
    secret_ref: String,
    target_kind: String,
    target_id: String,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    ttl_secs: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
struct ReasonRequest {
    #[serde(default)]
    reason: Option<String>,
}

fn parse_target_kind(raw: &str) -> Result<SecretLeaseTargetKind, JsonApiError> {
    match raw.trim() {
        "mcp_provider" => Ok(SecretLeaseTargetKind::McpProvider),
        "acp_agent" => Ok(SecretLeaseTargetKind::AcpAgent),
        "native_plugin" => Ok(SecretLeaseTargetKind::NativePlugin),
        "task" => Ok(SecretLeaseTargetKind::Task),
        other => Err(JsonApiError::bad_request(format!(
            "invalid target_kind: {other}"
        ))),
    }
}

fn approval_status_from_query(raw: Option<String>) -> Result<Option<ApprovalStatus>, JsonApiError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    match raw.trim() {
        "" => Ok(None),
        "pending" => Ok(Some(ApprovalStatus::Pending)),
        "approved" => Ok(Some(ApprovalStatus::Approved)),
        "denied" => Ok(Some(ApprovalStatus::Denied)),
        "expired" => Ok(Some(ApprovalStatus::Expired)),
        "consumed" => Ok(Some(ApprovalStatus::Consumed)),
        "revoked" => Ok(Some(ApprovalStatus::Revoked)),
        other => Err(JsonApiError::bad_request(format!(
            "invalid approval status: {other}"
        ))),
    }
}

fn parse_limit(req: &Request, default: usize) -> usize {
    req.query::<usize>("limit").unwrap_or(default)
}

pub(crate) fn routes() -> Router {
    Router::new()
        .push(
            Router::with_path("admin/projects/{project}/security-policy")
                .get(get_security_policy)
                .put(put_security_policy),
        )
        .push(Router::with_path("admin/secrets").get(list_secrets))
        .push(
            Router::with_path("admin/secrets/{secret_ref}")
                .put(put_secret)
                .delete(delete_secret),
        )
        .push(
            Router::with_path("admin/secret-leases")
                .get(list_secret_leases)
                .post(create_secret_lease),
        )
        .push(Router::with_path("admin/secret-leases/{lease_id}/revoke").post(revoke_secret_lease))
        .push(Router::with_path("admin/approvals").get(list_approvals))
        .push(Router::with_path("admin/approvals/{approval_id}/approve").post(approve_approval))
        .push(Router::with_path("admin/approvals/{approval_id}/deny").post(deny_approval))
        .push(Router::with_path("admin/approvals/{approval_id}/revoke").post(revoke_approval))
        .push(Router::with_path("admin/egress-audit").get(list_egress_audit))
}

#[handler]
async fn get_security_policy(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let project = required_param(req, "project")?;
    validate_project_identifier(&project)?;
    let policy = op
        .db
        .get_project_security_policy(&project)
        .map_err(JsonApiError::internal)?
        .unwrap_or_default();
    Ok(Json(json!(policy)))
}

#[handler]
async fn put_security_policy(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let project = required_param(req, "project")?;
    validate_project_identifier(&project)?;
    let policy: ProjectSecurityPolicy = parse_json(req).await?;
    let now = chrono::Utc::now().timestamp();
    let saved = op
        .db
        .upsert_project_security_policy(&project, &policy, &op.identity.principal, now)
        .map_err(JsonApiError::internal)?;
    Ok(Json(json!(saved)))
}

#[handler]
async fn list_secrets(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let vault = vault_for(&op.config)?;
    let refs = vault
        .list_secret_refs()
        .map_err(|error| JsonApiError::internal(format!("secret vault error: {error}")))?;
    Ok(Json(json!(refs)))
}

#[handler]
async fn put_secret(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let secret_ref = required_param(req, "secret_ref")?;
    let mut body: SecretWriteRequest = parse_json(req).await?;
    let vault = vault_for(&op.config)?;
    let put_result = vault.put_secret(&secret_ref, body.value.as_bytes());
    zeroize_string(&mut body.value);
    drop(body);
    put_result
        .map_err(|error| JsonApiError::bad_request(format!("secret vault error: {error}")))?;
    Ok(Json(json!({"secret_ref": secret_ref, "stored": true})))
}

#[handler]
async fn delete_secret(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let secret_ref = required_param(req, "secret_ref")?;
    let vault = vault_for(&op.config)?;
    let deleted = vault
        .delete_secret(&secret_ref)
        .map_err(|error| JsonApiError::internal(format!("secret vault error: {error}")))?;
    Ok(Json(json!({"secret_ref": secret_ref, "deleted": deleted})))
}

#[handler]
async fn create_secret_lease(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let body: SecretLeaseCreateRequest = parse_json(req).await?;
    validate_optional_project_identifier(body.project.as_deref())?;
    let target_kind = parse_target_kind(&body.target_kind)?;
    let now = chrono::Utc::now().timestamp();
    let created = op
        .db
        .create_secret_lease(
            &webcodex_store::NewSecretLease {
                secret_ref: body.secret_ref,
                target_kind,
                target_id: body.target_id,
                project: body.project,
                issued_by: op.identity.principal.clone(),
                ttl_secs: body.ttl_secs,
            },
            now,
        )
        .map_err(JsonApiError::internal)?
        .map_err(|error| JsonApiError::bad_request(error.code()))?;
    Ok(Json(json!(created)))
}

#[handler]
async fn list_secret_leases(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let project = req.query::<String>("project");
    validate_optional_project_identifier(project.as_deref())?;
    let limit = parse_limit(req, 100);
    let leases = op
        .db
        .list_secret_leases(project.as_deref(), limit)
        .map_err(JsonApiError::internal)?;
    Ok(Json(json!(leases)))
}

#[handler]
async fn revoke_secret_lease(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let lease_id = required_param(req, "lease_id")?;
    let body: ReasonRequest = parse_json(req).await.unwrap_or_default();
    let reason = body
        .reason
        .unwrap_or_else(|| "operator_revoked".to_string());
    let now = chrono::Utc::now().timestamp();
    let revoked = op
        .db
        .revoke_secret_lease(&lease_id, &reason, now)
        .map_err(JsonApiError::internal)?
        .ok_or_else(|| JsonApiError::new(StatusCode::NOT_FOUND, "secret_lease_not_found"))?;
    // Push the revocation to every connected streaming Runner session. Any
    // session that misses the live push receives it from the durable pending
    // ledger on reconnect. No secret value is ever included on the wire.
    if op.runners.is_some() {
        crate::runner_session::broadcast_control_envelope(
            &crate::runner_protocol::RunnerEnvelope::RevokeSecretLease {
                request: crate::runner_protocol::RevokeSecretLeaseRequest {
                    lease_id: revoked.lease_id.clone(),
                    target_kind: revoked.target_kind,
                    target_id: revoked.target_id.clone(),
                },
            },
        );
    }
    Ok(Json(json!(revoked)))
}

#[handler]
async fn list_approvals(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let status = approval_status_from_query(req.query::<String>("status"))?;
    let project = req.query::<String>("project");
    validate_optional_project_identifier(project.as_deref())?;
    let limit = parse_limit(req, 100);
    let approvals = op
        .db
        .list_approvals(status, project.as_deref(), limit)
        .map_err(JsonApiError::internal)?;
    Ok(Json(json!(approvals)))
}

#[handler]
async fn approve_approval(req: &mut Request, depot: &mut Depot) -> ApiResult {
    decide(req, depot, true).await
}

#[handler]
async fn deny_approval(req: &mut Request, depot: &mut Depot) -> ApiResult {
    decide(req, depot, false).await
}

async fn decide(req: &mut Request, depot: &mut Depot, approve: bool) -> ApiResult {
    let op = guard(req, depot)?;
    let approval_id = required_param(req, "approval_id")?;
    let body: ReasonRequest = parse_json(req).await.unwrap_or_default();
    let now = chrono::Utc::now().timestamp();
    let record = op
        .db
        .decide_approval(
            &approval_id,
            approve,
            &op.identity.principal,
            op.identity.kind,
            op.identity.channel,
            Some(&op.identity.peer_ip),
            body.reason.as_deref(),
            now,
        )
        .map_err(JsonApiError::internal)?
        .map_err(|error| JsonApiError::new(StatusCode::CONFLICT, error.code()))?;
    Ok(Json(json!(record)))
}

#[handler]
async fn revoke_approval(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let approval_id = required_param(req, "approval_id")?;
    let body: ReasonRequest = parse_json(req).await.unwrap_or_default();
    let reason = body
        .reason
        .unwrap_or_else(|| "operator_revoked".to_string());
    let now = chrono::Utc::now().timestamp();
    let record = op
        .db
        .revoke_approval(
            &approval_id,
            &op.identity.principal,
            op.identity.kind,
            op.identity.channel,
            Some(op.identity.peer_ip.as_str()),
            &reason,
            now,
        )
        .map_err(JsonApiError::internal)?
        .map_err(|error| JsonApiError::new(StatusCode::CONFLICT, error.code()))?;
    Ok(Json(json!(record)))
}

#[handler]
async fn list_egress_audit(req: &mut Request, depot: &mut Depot) -> ApiResult {
    let op = guard(req, depot)?;
    let project = req.query::<String>("project");
    validate_optional_project_identifier(project.as_deref())?;
    let limit = parse_limit(req, 200);
    let records = op
        .db
        .list_data_egress_audit(project.as_deref(), limit)
        .map_err(JsonApiError::internal)?;
    Ok(Json(json!(records)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use salvo::writing::Scribe;

    fn rendered_status(error: JsonApiError) -> Option<StatusCode> {
        let mut response = Response::default();
        error.render(&mut response);
        response.status_code
    }

    #[test]
    fn project_identifier_validation_matches_store_bounds() {
        assert!(is_valid_project_identifier("project-one"));
        assert!(is_valid_project_identifier(&"a".repeat(256)));
        assert!(!is_valid_project_identifier(""));
        assert!(!is_valid_project_identifier("   "));
        assert!(!is_valid_project_identifier(&"a".repeat(257)));
        assert!(!is_valid_project_identifier("bad\nproject"));
        assert!(!is_valid_project_identifier("bad\0project"));
        assert!(!is_valid_project_identifier("bad\x7fproject"));
    }

    #[test]
    fn invalid_project_identifier_maps_to_bad_request() {
        let error = validate_project_identifier("bad\nproject").expect_err("must reject");
        assert_eq!(rendered_status(error), Some(StatusCode::BAD_REQUEST));
        assert!(validate_project_identifier("good-project").is_ok());

        assert!(validate_optional_project_identifier(None).is_ok());
        assert!(validate_optional_project_identifier(Some("")).is_ok());
        assert!(validate_optional_project_identifier(Some("   ")).is_ok());
        let error =
            validate_optional_project_identifier(Some("bad\nproject")).expect_err("must reject");
        assert_eq!(rendered_status(error), Some(StatusCode::BAD_REQUEST));
    }
}
