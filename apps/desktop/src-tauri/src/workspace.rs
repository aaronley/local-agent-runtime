//! Desktop uses the same authorized, bounded product endpoints as the WebUI.
//! Plugin reload is an explicit action dispatched through the canonical Plugin gate.
//! The WebView never receives a credential or chooses a URL, header, or tool.
use crate::error::{DesktopError, DesktopResult};
use crate::models::StoredRuntime;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::AsyncReadExt;

const CHATGPT_CHECK_ROUTE: &str = "/api/runtime-console/chatgpt-check";
const APPROVALS_ROUTE: &str = "/api/admin/approvals";
const OPERATOR_CONFIRM_HEADER: &str = "x-webcodex-operator-confirm";
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkspaceRequest {
    Overview {},
    Projects {},
    RunnerDetails {},
    BrowserStatus {},
    ChatgptCheck {},
    Windows {},
    Sessions {
        project: String,
    },
    Session {
        project: String,
        session_id: String,
    },
    Window {
        client_window_key: String,
    },
    Extensions {
        project: String,
    },
    ProjectGit {
        project: String,
    },
    Instruction {
        project: String,
        source_scope: String,
        path: String,
        fingerprint: String,
    },
    PluginReload {
        project: String,
        plugin: String,
    },
}

fn route_stage(route: &str) -> &'static str {
    let path = route.split_once('?').map_or(route, |(path, _)| path);
    match path {
        "/api/runtime-console/overview" => "workspace_overview",
        "/api/runtime-console/projects" => "workspace_projects",
        "/api/runtime-console/runner" => "workspace_runner",
        "/api/runtime-console/browser-status" => "workspace_browser_status",
        CHATGPT_CHECK_ROUTE => "workspace_chatgpt_check",
        "/api/runtime-console/windows" => "workspace_windows",
        "/api/runtime-console/window" => "workspace_window",
        "/api/runtime-console/workflow-sessions" => "workspace_sessions",
        "/api/runtime-console/workflow-session" => "workspace_session",
        "/api/runtime-console/extensions" => "workspace_extensions",
        "/api/runtime-console/project-git" => "workspace_project_git",
        "/api/runtime-console/instruction" => "workspace_instruction",
        "/api/runtime-console/plugin-reload" => "workspace_plugin_reload",
        APPROVALS_ROUTE => "approvals_list",
        path if path.starts_with("/api/admin/approvals/") => "approvals_decide",
        _ => "workspace_request",
    }
}

pub fn unavailable() -> DesktopError {
    DesktopError::new(
        "workspace_unavailable",
        "Workspace could not be refreshed",
        "Check the Server and Runner, then refresh.",
    )
}

fn authentication_required() -> DesktopError {
    DesktopError::new(
        "workspace_authentication_required",
        "Server authentication is missing or expired",
        "Restore the saved user credential, then refresh.",
    )
}

fn response_error(status: reqwest::StatusCode) -> DesktopError {
    match status {
        reqwest::StatusCode::UNAUTHORIZED => authentication_required(),
        reqwest::StatusCode::FORBIDDEN => DesktopError::new(
            "workspace_permission_denied",
            "The user cannot access this Server view",
            "Check the existing user's permissions on the Server.",
        ),
        _ => unavailable(),
    }
    .with_http_status(status.as_u16())
}

fn unreachable() -> DesktopError {
    DesktopError::new(
        "workspace_server_unreachable",
        "The Server could not be reached",
        "Check the Server address and connection, then refresh.",
    )
}

fn runner_body(client_id: &str) -> Value {
    json!({"client_id": client_id, "project_limit": 200})
}

fn request_body(
    request: WorkspaceRequest,
    runner: Option<&str>,
) -> DesktopResult<(&'static str, Value)> {
    // These selectors are identities, not paths. Authorization remains at the Server.
    let valid = |value: &str| {
        !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control)
    };
    let own_project = |value: &str| {
        runner.is_some_and(|runner| valid(value) && value.starts_with(&format!("agent:{runner}:")))
    };
    Ok(match request {
        WorkspaceRequest::Overview {} => ("overview", json!({})),
        WorkspaceRequest::Projects {} => ("projects", json!({"limit": 200})),
        WorkspaceRequest::RunnerDetails {} => {
            ("runner", runner_body(runner.ok_or_else(unavailable)?))
        }
        WorkspaceRequest::BrowserStatus {} if runner.is_some() => {
            ("browser-status", json!({"client_id": runner}))
        }
        WorkspaceRequest::Windows {} => ("windows", json!({"limit": 64})),
        WorkspaceRequest::Sessions { project } if valid(&project) => (
            "workflow-sessions",
            json!({"project": project, "limit": 50}),
        ),
        WorkspaceRequest::Session {
            project,
            session_id,
        } if valid(&project) && valid(&session_id) => (
            "workflow-session",
            json!({"project": project, "session_id": session_id, "limit": 50}),
        ),
        WorkspaceRequest::Window { client_window_key } if valid(&client_window_key) => (
            "window",
            json!({"client_window_key": client_window_key, "activity_limit": 30, "session_limit": 20}),
        ),
        WorkspaceRequest::Extensions { project } if valid(&project) => {
            ("extensions", json!({"project": project}))
        }
        WorkspaceRequest::ProjectGit { project } if valid(&project) => {
            ("project-git", json!({"project": project}))
        }
        WorkspaceRequest::Instruction {
            project,
            source_scope,
            path,
            fingerprint,
        } if valid(&project)
            && matches!(source_scope.as_str(), "runner" | "project")
            && path.len() <= 4096
            && fingerprint.len() <= 128 =>
        {
            (
                "instruction",
                json!({"project":project,"source_scope":source_scope,"path":path,"fingerprint":fingerprint}),
            )
        }
        WorkspaceRequest::PluginReload { project, plugin }
            if own_project(&project) && valid(&plugin) && plugin.len() <= 64 =>
        {
            ("plugin-reload", json!({"project":project,"plugin":plugin}))
        }
        _ => return Err(unavailable()),
    })
}

pub(crate) async fn observe_runner(
    runtime: &StoredRuntime,
    client_id: &str,
) -> DesktopResult<Value> {
    post(
        runtime,
        "/api/runtime-console/runner?include_sessions=false",
        runner_body(client_id),
        Duration::from_secs(12),
    )
    .await
}

fn approvals_local_only() -> DesktopError {
    DesktopError::new(
        "approvals_local_only",
        "Local approvals are only available for an owned local Server",
        "Connect to the local WebCodex runtime to manage pending approvals.",
    )
}

fn approvals_invalid_request() -> DesktopError {
    DesktopError::new(
        "approvals_invalid_request",
        "The approval request is invalid",
        "Refresh the approvals list and try again.",
    )
}

fn approvals_unreachable() -> DesktopError {
    DesktopError::new(
        "approvals_server_unreachable",
        "The local Server could not be reached",
        "Check the local Server status, then refresh approvals.",
    )
}

fn approval_response_error(status: reqwest::StatusCode) -> DesktopError {
    match status {
        reqwest::StatusCode::UNAUTHORIZED => DesktopError::new(
            "approvals_authentication_required",
            "Local operator authorization is missing or expired",
            "Reconnect to the local WebCodex runtime, then refresh approvals.",
        ),
        reqwest::StatusCode::FORBIDDEN => DesktopError::new(
            "approvals_permission_denied",
            "The operator cannot manage approvals",
            "Use the Desktop-owned local Server, then refresh approvals.",
        ),
        reqwest::StatusCode::BAD_REQUEST => approvals_invalid_request(),
        reqwest::StatusCode::NOT_FOUND => DesktopError::new(
            "approvals_not_found",
            "The approval request was not found",
            "Refresh the approvals list.",
        ),
        reqwest::StatusCode::CONFLICT => DesktopError::new(
            "approvals_conflict",
            "The approval is no longer pending",
            "Refresh the approvals list and review the current state.",
        ),
        _ => DesktopError::new(
            "approvals_request_failed",
            "Approvals could not be read or updated",
            "Check the local Server status, then refresh.",
        ),
    }
    .with_http_status(status.as_u16())
}

fn operator_headers(token: &str) -> DesktopResult<HeaderMap> {
    let mut headers = HeaderMap::new();
    let authorization = HeaderValue::from_str(&format!("Bearer {}", token.trim()))
        .map_err(|_| approvals_invalid_request().with_stage("approvals_auth"))?;
    headers.insert(AUTHORIZATION, authorization);
    headers.insert(OPERATOR_CONFIRM_HEADER, HeaderValue::from_static("1"));
    Ok(headers)
}

fn normalized_approval_status(status: Option<String>) -> DesktopResult<Option<String>> {
    let Some(status) = status else {
        return Ok(None);
    };
    let status = status.trim();
    if status.is_empty() {
        return Ok(None);
    }
    if status.len() > 64 || status.chars().any(char::is_control) {
        return Err(approvals_invalid_request().with_stage("approvals_list"));
    }
    Ok(Some(status.to_owned()))
}

fn approval_action(decision: &str) -> DesktopResult<&'static str> {
    match decision {
        "approve" => Ok("approve"),
        "deny" => Ok("deny"),
        "revoke" => Ok("revoke"),
        _ => Err(approvals_invalid_request().with_stage("approvals_decide")),
    }
}

fn validate_approval_id(approval_id: &str) -> DesktopResult<()> {
    if webcodex_core::security_plane::is_valid_approval_id(approval_id) {
        Ok(())
    } else {
        Err(approvals_invalid_request().with_stage("approvals_decide"))
    }
}

fn approval_decision_body(reason: Option<&str>) -> Value {
    json!({ "reason": reason })
}

fn build_approval_url(
    base_url: &str,
    stage: &'static str,
    segments: &[&str],
    status: Option<&str>,
) -> DesktopResult<url::Url> {
    let mut url = url::Url::parse(base_url).map_err(|_| unavailable().with_stage(stage))?;
    if !matches!(url.scheme(), "http" | "https")
        || !matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "::1"))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(unavailable().with_stage(stage));
    }
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| unavailable().with_stage(stage))?;
        path.clear();
        for segment in segments {
            path.push(segment);
        }
    }
    if let Some(status) = status {
        url.query_pairs_mut().append_pair("status", status);
    }
    Ok(url)
}

#[derive(Debug, Serialize)]
pub struct LocalOperatorAccess {
    pub base_url: String,
    pub operator_token: String,
}

pub async fn local_operator_access(
    runtime: &StoredRuntime,
    owned_local: bool,
) -> DesktopResult<LocalOperatorAccess> {
    if !owned_local {
        return Err(approvals_local_only());
    }
    let operator_token = crate::state::read_local_operator_token(runtime).await?;
    Ok(LocalOperatorAccess {
        base_url: runtime.server_url.clone(),
        operator_token,
    })
}

pub async fn list_human_approvals(
    runtime: &StoredRuntime,
    owned_local: bool,
    status: Option<String>,
) -> DesktopResult<Value> {
    if !owned_local {
        return Err(approvals_local_only());
    }
    let stage = route_stage(APPROVALS_ROUTE);
    let status = normalized_approval_status(status)?;
    let url = build_approval_url(
        &runtime.server_url,
        stage,
        &["api", "admin", "approvals"],
        status.as_deref(),
    )?;
    let token = crate::state::read_local_operator_token(runtime).await?;
    local_operator_request(stage, url, token, None).await
}

pub async fn decide_human_approval(
    runtime: &StoredRuntime,
    owned_local: bool,
    approval_id: String,
    decision: String,
    reason: Option<String>,
) -> DesktopResult<Value> {
    if !owned_local {
        return Err(approvals_local_only());
    }
    let stage = "approvals_decide";
    let action = approval_action(&decision)?;
    validate_approval_id(&approval_id)?;
    let url = build_approval_url(
        &runtime.server_url,
        stage,
        &["api", "admin", "approvals", &approval_id, action],
        None,
    )?;
    let token = crate::state::read_local_operator_token(runtime).await?;
    local_operator_request(
        stage,
        url,
        token,
        Some(approval_decision_body(reason.as_deref())),
    )
    .await
}

async fn local_operator_request(
    stage: &'static str,
    url: url::Url,
    token: String,
    body: Option<Value>,
) -> DesktopResult<Value> {
    let headers = operator_headers(&token)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(12))
        .no_proxy()
        .build()
        .map_err(|_| unavailable().with_stage(stage))?;
    let request = if let Some(body) = body {
        client.post(url).json(&body)
    } else {
        client.get(url)
    };
    let result = request.headers(headers).send().await;
    drop(token);
    let mut response = result.map_err(|_| approvals_unreachable().with_stage(stage))?;
    if !response.status().is_success() {
        return Err(approval_response_error(response.status()).with_stage(stage));
    }
    read_bounded_json(&mut response, stage).await
}

pub async fn query(runtime: &StoredRuntime, request: WorkspaceRequest) -> DesktopResult<Value> {
    let (route, body) = request_body(request, runtime.runner_client_id.as_deref())?;
    post(
        runtime,
        &format!("/api/runtime-console/{route}"),
        body,
        Duration::from_secs(12),
    )
    .await
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum CheckScope {
    Account,
    LocalServer,
}

#[derive(Deserialize, Serialize)]
struct RunnerCheck {
    client_id: String,
    scope: CheckScope,
    last_check_at_ms: Option<i64>,
}

pub(super) async fn chatgpt_check(
    runtime: &StoredRuntime,
    runner: &str,
    owned_local: bool,
) -> DesktopResult<Value> {
    let read = |token, scope| async move {
        let check: RunnerCheck = post_authorized(
            runtime,
            CHATGPT_CHECK_ROUTE,
            json!({"client_id":runner}),
            Duration::from_secs(12),
            token,
        )
        .await?;
        if check.client_id != runner || check.scope != scope {
            return Err(unavailable());
        }
        Ok(check)
    };
    // Only the native local binding can supply the second credential. Complete
    // the personal read last, so an expired account or inaccessible Runner wins.
    let local = if owned_local {
        Some(
            match crate::state::read_local_operator_token(runtime).await {
                Ok(operator) => read(operator, CheckScope::LocalServer).await,
                Err(error) => Err(error),
            },
        )
    } else {
        None
    };
    let personal = read_user_token(runtime, route_stage(CHATGPT_CHECK_ROUTE)).await?;
    let account = read(personal, CheckScope::Account).await?;
    let latest = match local {
        Some(Ok(check)) if check.last_check_at_ms > account.last_check_at_ms => check,
        Some(Err(error)) if account.last_check_at_ms.is_none() => return Err(error),
        _ => account,
    };
    serde_json::to_value(latest).map_err(|_| unavailable())
}

// Native callers choose fixed routes and schemas; never expose a generic WebView dispatch.
pub(crate) async fn post(
    runtime: &StoredRuntime,
    route: &str,
    body: Value,
    timeout: Duration,
) -> DesktopResult<Value> {
    let token = read_user_token(runtime, route_stage(route)).await?;
    post_authorized(runtime, route, body, timeout, token).await
}

async fn read_user_token(runtime: &StoredRuntime, stage: &'static str) -> DesktopResult<String> {
    let token_path = runtime
        .user_token_file
        .as_ref()
        .ok_or_else(|| authentication_required().with_stage(stage))?;
    let mut token = String::new();
    tokio::fs::File::open(token_path)
        .await
        .map_err(|_| authentication_required().with_stage(stage))?
        .take(16_385)
        .read_to_string(&mut token)
        .await
        .map_err(|_| authentication_required().with_stage(stage))?;
    if token.len() > 16_384 || token.trim().is_empty() {
        return Err(authentication_required().with_stage(stage));
    }
    Ok(token)
}

async fn post_authorized<T: DeserializeOwned>(
    runtime: &StoredRuntime,
    route: &str,
    body: Value,
    timeout: Duration,
    token: String,
) -> DesktopResult<T> {
    let stage = route_stage(route);
    let mut url =
        url::Url::parse(&runtime.server_url).map_err(|_| unavailable().with_stage(stage))?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(unavailable().with_stage(stage));
    }
    let (path, query) = route
        .split_once('?')
        .map_or((route, None), |(path, query)| (path, Some(query)));
    url.set_path(path);
    url.set_query(query);
    url.set_fragment(None);
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout);
    if matches!(
        url.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
    ) {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|_| unavailable().with_stage(stage))?;
    let mut response = client
        .post(url)
        .bearer_auth(token.trim())
        .json(&body)
        .send()
        .await
        .map_err(|_| unreachable().with_stage(stage))?;
    drop(token);
    if !response.status().is_success() {
        return Err(response_error(response.status()).with_stage(stage));
    }
    read_bounded_json(&mut response, stage).await
}

async fn read_bounded_json<T: DeserializeOwned>(
    response: &mut reqwest::Response,
    stage: &'static str,
) -> DesktopResult<T> {
    if response
        .content_length()
        .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
    {
        return Err(unavailable().with_stage(stage));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| unavailable().with_stage(stage))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(unavailable().with_stage(stage));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| unavailable().with_stage(stage))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn response_failures_preserve_authentication_and_permission_boundaries() {
        assert_eq!(
            response_error(reqwest::StatusCode::UNAUTHORIZED).code,
            "workspace_authentication_required"
        );
        assert_eq!(
            response_error(reqwest::StatusCode::FORBIDDEN).code,
            "workspace_permission_denied"
        );
        assert_eq!(
            response_error(reqwest::StatusCode::INTERNAL_SERVER_ERROR).code,
            "workspace_unavailable"
        );
    }
    #[test]
    fn approval_routes_encode_status_and_validate_decisions() {
        let list = build_approval_url(
            "http://127.0.0.1:8080",
            "approvals_list",
            &["api", "admin", "approvals"],
            Some("pending"),
        )
        .unwrap();
        assert_eq!(
            list.as_str(),
            "http://127.0.0.1:8080/api/admin/approvals?status=pending"
        );
        let encoded = build_approval_url(
            "http://127.0.0.1:8080",
            "approvals_list",
            &["api", "admin", "approvals"],
            Some("pending&limit=1"),
        )
        .unwrap();
        assert_eq!(
            encoded
                .query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect::<Vec<_>>(),
            vec![("status".to_string(), "pending&limit=1".to_string())]
        );
        let decide = build_approval_url(
            "http://127.0.0.1:8080",
            "approvals_decide",
            &["api", "admin", "approvals", "wc_appr_abcdefgh", "revoke"],
            None,
        )
        .unwrap();
        assert_eq!(
            decide.as_str(),
            "http://127.0.0.1:8080/api/admin/approvals/wc_appr_abcdefgh/revoke"
        );
        assert!(build_approval_url(
            "http://192.168.1.5:8080",
            "approvals_list",
            &["api", "admin", "approvals"],
            None,
        )
        .is_err());
        for decision in ["approve", "deny", "revoke"] {
            assert_eq!(approval_action(decision).unwrap(), decision);
        }
        assert_eq!(
            approval_action("delete").unwrap_err().code,
            "approvals_invalid_request"
        );
        assert_eq!(
            approval_action("Approve").unwrap_err().code,
            "approvals_invalid_request"
        );
        assert!(validate_approval_id("wc_appr_abcdefgh").is_ok());
        assert!(validate_approval_id("../escape").is_err());
        assert_eq!(normalized_approval_status(None).unwrap(), None);
        assert_eq!(
            normalized_approval_status(Some(" pending ".into())).unwrap(),
            Some("pending".into())
        );
        assert!(normalized_approval_status(Some("bad\nstatus".into())).is_err());
        assert_eq!(
            approval_decision_body(Some("operator reason")),
            json!({"reason": "operator reason"})
        );
        assert_eq!(approval_decision_body(None), json!({"reason": null}));
    }

    #[test]
    fn operator_headers_include_bearer_and_confirmation() {
        let headers = operator_headers("wc_op_test").unwrap();
        assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer wc_op_test");
        assert_eq!(headers.get(OPERATOR_CONFIRM_HEADER).unwrap(), "1");
        assert!(operator_headers("wc_op_bad\ntoken").is_err());
    }

    #[test]
    fn approval_response_failures_are_serializable_errors() {
        let unauthorized = approval_response_error(reqwest::StatusCode::UNAUTHORIZED);
        assert_eq!(unauthorized.code, "approvals_authentication_required");
        assert!(serde_json::to_string(&unauthorized).is_ok());
        assert_eq!(
            approval_response_error(reqwest::StatusCode::FORBIDDEN).code,
            "approvals_permission_denied"
        );
        assert_eq!(
            approval_response_error(reqwest::StatusCode::CONFLICT).code,
            "approvals_conflict"
        );
        assert_eq!(
            approval_response_error(reqwest::StatusCode::BAD_REQUEST).code,
            "approvals_invalid_request"
        );
    }

    #[test]
    fn request_vocabulary_is_closed_and_selectors_are_bounded() {
        assert!(serde_json::from_value::<WorkspaceRequest>(
            json!({"kind":"overview","url":"https://other.example"})
        )
        .is_err());
        assert!(serde_json::from_value::<WorkspaceRequest>(json!({"kind":"run_shell"})).is_err());
        assert!(request_body(
            WorkspaceRequest::Sessions {
                project: "x".repeat(513)
            },
            Some("runner")
        )
        .is_err());
        assert!(request_body(WorkspaceRequest::ChatgptCheck {}, None).is_err());
        assert!(request_body(WorkspaceRequest::ChatgptCheck {}, Some("mini")).is_err());
        assert_eq!(
            request_body(WorkspaceRequest::Overview {}, Some("mini"))
                .unwrap()
                .1,
            json!({})
        );
    }
}
