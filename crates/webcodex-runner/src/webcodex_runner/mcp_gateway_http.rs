//! Bounded, fail-closed Streamable HTTP transport for the Runner-owned MCP gateway.
//!
//! Shares provider identity, RMCP protocol handling, schema preflight, result
//! validation, diagnostics, and reload fencing with the local STDIO gateway.
//! Enforces HTTPS-only endpoints, TLS verification, redirect rejection,
//! public-IP-only DNS resolution with address pinning, secret-only header
//! injection from Runner process environment variables, and zero automatic
//! replay after dispatch.

use super::config::McpGatewayProviderConfig;
use super::mcp_gateway::{
    is_provider_notification, mark_service_started, provider_request_id, remember_service_end,
    remember_terminal_fault, validate_initialize_response_version, ReaderFault,
    TerminalObservation, UnsolicitedWindow,
};
use super::shell::is_sensitive_env_key;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE, USER_AGENT};
use rmcp::model::{ClientRequest, JsonRpcMessage, ProtocolVersion, RequestId};
use rmcp::service::{RoleClient, RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;
use serde_json::Value;
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use url::{Host, Url};
use webcodex_core::mcp_gateway::{
    MCP_GATEWAY_MAX_HEADER_MAPPINGS, MCP_GATEWAY_MAX_MESSAGE_BYTES,
    MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES, MCP_GATEWAY_MAX_URL_BYTES,
};

const MAX_HEADER_NAME_BYTES: usize = 128;
const MAX_HEADER_VALUE_BYTES: usize = 8 * 1024;
const MAX_SESSION_ID_BYTES: usize = 256;
const MAX_SSE_RESPONSE_BYTES: usize = MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES * 2;
const MAX_SSE_EVENTS_PER_RESPONSE: usize = 64;
const MAX_SSE_LINES_PER_RESPONSE: usize = 4_096;
const DNS_RESOLUTION_TIMEOUT_CAP: Duration = Duration::from_secs(10);
const SESSION_DELETE_TIMEOUT: Duration = Duration::from_millis(500);
const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";
const MCP_PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";

const RESERVED_HTTP_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "connection",
    "content-length",
    "content-type",
    "cookie",
    "forwarded",
    "host",
    "keep-alive",
    "mcp-protocol-version",
    "mcp-session-id",
    "origin",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
];

#[derive(Debug, Clone)]
pub(crate) struct ValidatedEndpoint {
    pub(crate) url: Url,
    pub(crate) resolver_host: Option<String>,
    pub(crate) pinned_addrs: Vec<SocketAddr>,
}

pub(crate) struct StreamableHttpTransport {
    outgoing: mpsc::Sender<TxJsonRpcMessage<RoleClient>>,
    incoming: mpsc::Receiver<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: Arc<Mutex<TerminalObservation>>,
}

#[derive(Clone)]
pub(crate) struct StreamableHttpHandle {
    client: reqwest::Client,
    endpoint_url: Url,
    secret_headers: HeaderMap,
    session_id: Arc<Mutex<Option<String>>>,
    cancel: watch::Sender<bool>,
}

impl StreamableHttpHandle {
    pub(crate) fn close_best_effort(&self, runtime: &tokio::runtime::Runtime) {
        let _ = self.cancel.send(true);
        let session_id = self
            .session_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(session_id) = session_id else {
            return;
        };
        let client = self.client.clone();
        let url = self.endpoint_url.clone();
        let mut headers = self.secret_headers.clone();
        if let Ok(value) = HeaderValue::from_str(&session_id) {
            headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), value);
        }
        let _ = runtime.block_on(async move {
            let _ = tokio::time::timeout(
                SESSION_DELETE_TIMEOUT,
                client.delete(url).headers(headers).send(),
            )
            .await;
        });
    }

    /// Best-effort session `DELETE` plus owned Tokio runtime teardown safe to
    /// call even from inside an outer Tokio `block_on` context (such as Runner
    /// signal/SCM shutdown or Unix SIGHUP config reload).
    pub(crate) fn close_best_effort_and_shutdown(&self, runtime: Option<tokio::runtime::Runtime>) {
        let _ = self.cancel.send(true);
        let Some(runtime) = runtime else {
            return;
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            let handle = self.clone();
            // Keep the owned Runtime in a shared slot so a thread-spawn failure
            // (which drops the closure on the calling Tokio thread) cannot invoke
            // `Runtime::drop` inside an active Tokio context.
            let runtime_slot = Arc::new(Mutex::new(Some(runtime)));
            let worker_slot = Arc::clone(&runtime_slot);
            if let Ok(join) = std::thread::Builder::new()
                .name("wc-mcp-http-close".to_string())
                .spawn(move || {
                    let runtime = worker_slot
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .take();
                    if let Some(runtime) = runtime {
                        handle.close_best_effort(&runtime);
                        runtime.shutdown_timeout(Duration::from_secs(1));
                    }
                })
            {
                let _ = join.join();
            }
            let remaining = runtime_slot
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .take();
            if let Some(runtime) = remaining {
                runtime.shutdown_background();
            }
        } else {
            self.close_best_effort(&runtime);
            runtime.shutdown_timeout(Duration::from_secs(1));
        }
    }
}

impl StreamableHttpTransport {
    fn new(
        outgoing: mpsc::Sender<TxJsonRpcMessage<RoleClient>>,
        incoming: mpsc::Receiver<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
        reader_fault: Arc<Mutex<TerminalObservation>>,
    ) -> Self {
        Self {
            outgoing,
            incoming,
            reader_fault,
        }
    }
}

impl Transport<RoleClient> for StreamableHttpTransport {
    type Error = std::io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        let outgoing = self.outgoing.clone();
        let fault = Arc::clone(&self.reader_fault);
        async move {
            outgoing.send(item).await.map_err(|_| {
                remember_terminal_fault(&fault, ReaderFault::Eof);
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "MCP provider streamable_http transport is closed",
                )
            })
        }
    }

    fn receive(&mut self) -> impl Future<Output = Option<RxJsonRpcMessage<RoleClient>>> + Send {
        async {
            match self.incoming.recv().await {
                Some(Ok(message)) => Some(message),
                Some(Err(fault)) => {
                    remember_terminal_fault(&self.reader_fault, fault);
                    None
                }
                None => {
                    remember_terminal_fault(&self.reader_fault, ReaderFault::Eof);
                    None
                }
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async {
            remember_service_end(&self.reader_fault);
            Ok(())
        }
    }
}

impl Drop for StreamableHttpTransport {
    fn drop(&mut self) {
        remember_service_end(&self.reader_fault);
    }
}

pub(crate) fn validate_streamable_http_url_static(raw: &str) -> Result<Url, String> {
    if raw.is_empty()
        || raw.len() > MCP_GATEWAY_MAX_URL_BYTES
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!(
            "streamable_http url must be 1..={MCP_GATEWAY_MAX_URL_BYTES} printable bytes"
        ));
    }
    let url = Url::parse(raw).map_err(|_| "streamable_http url is not a valid URL".to_string())?;
    if url.scheme() != "https" {
        return Err("streamable_http url must use the https scheme".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("streamable_http url must not contain embedded credentials".to_string());
    }
    if url.fragment().is_some() {
        return Err("streamable_http url must not contain a fragment".to_string());
    }
    if url.port() == Some(0) || url.port_or_known_default().is_none() {
        return Err("streamable_http url must specify a valid port".to_string());
    }
    match url.host() {
        None => return Err("streamable_http url must include a host".to_string()),
        Some(Host::Domain(domain)) => {
            let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if normalized.is_empty()
                || normalized == "localhost"
                || normalized.ends_with(".localhost")
                || normalized.ends_with(".local")
                || normalized.ends_with(".internal")
                || normalized.ends_with(".arpa")
            {
                return Err("streamable_http url host is blocked by SSRF policy".to_string());
            }
        }
        Some(Host::Ipv4(ip)) => {
            if !ipv4_is_public(ip) {
                return Err(
                    "streamable_http url IPv4 literal must be publicly routable".to_string()
                );
            }
        }
        Some(Host::Ipv6(ip)) => {
            if !ipv6_is_public(ip) {
                return Err(
                    "streamable_http url IPv6 literal must be publicly routable".to_string()
                );
            }
        }
    }
    Ok(url)
}

pub(crate) fn validate_streamable_http_header_name(
    name: &str,
    has_bearer_token_env: bool,
) -> Result<HeaderName, String> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES || !name.is_ascii() {
        return Err("streamable_http header name must be 1..=128 ASCII bytes".to_string());
    }
    let parsed = HeaderName::from_bytes(name.as_bytes())
        .map_err(|_| "streamable_http header name is invalid".to_string())?;
    let lower = parsed.as_str();
    if RESERVED_HTTP_HEADERS.contains(&lower) {
        return Err(format!(
            "streamable_http header '{name}' is reserved by the transport"
        ));
    }
    if has_bearer_token_env && lower == "authorization" {
        return Err(
            "streamable_http may not map 'Authorization' in headers_from_env when bearer_token_env is also set"
                .to_string(),
        );
    }
    Ok(parsed)
}

pub(crate) fn ipv4_is_public(ip: Ipv4Addr) -> bool {
    webcodex_core::egress_policy::ipv4_is_public(ip)
}

pub(crate) fn ipv6_is_public(ip: Ipv6Addr) -> bool {
    webcodex_core::egress_policy::ipv6_is_public(ip)
}

pub(crate) fn ip_is_public(ip: IpAddr) -> bool {
    webcodex_core::egress_policy::ip_is_public(ip)
}

fn policy_allows_endpoint(
    policy: &webcodex_core::egress_policy::EgressPolicy,
    url: &url::Url,
    port: u16,
) -> Result<(), &'static str> {
    let host = url.host_str().ok_or("provider_endpoint_blocked")?;
    webcodex_core::egress_policy::evaluate_egress_host_port(policy, Some(url.scheme()), host, port)
        .map_err(|_| "provider_endpoint_blocked")
}

fn validate_secret_header_value(raw: &str) -> Result<HeaderValue, &'static str> {
    if raw.is_empty()
        || raw.len() > MAX_HEADER_VALUE_BYTES
        || raw.trim().is_empty()
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err("provider_header_invalid");
    }
    let mut value = HeaderValue::from_str(raw).map_err(|_| "provider_header_invalid")?;
    value.set_sensitive(true);
    Ok(value)
}

pub(crate) fn resolve_streamable_http_headers(
    config: &McpGatewayProviderConfig,
) -> Result<HeaderMap, &'static str> {
    if config.headers_from_env.len() > MCP_GATEWAY_MAX_HEADER_MAPPINGS {
        return Err("provider_header_invalid");
    }
    let mut headers = HeaderMap::new();
    let mut seen_names = HashSet::new();
    if let Some(source) = config.bearer_token_env.as_deref() {
        if source.is_empty() || is_sensitive_env_key(source) {
            return Err("provider_env_forbidden");
        }
        let token = match std::env::var(source) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return Err("provider_env_missing"),
            Err(std::env::VarError::NotUnicode(_)) => return Err("provider_header_invalid"),
        };
        if token.is_empty()
            || token.len() > MAX_HEADER_VALUE_BYTES
            || token.trim().is_empty()
            || token.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return Err("provider_header_invalid");
        }
        let value = validate_secret_header_value(&format!("Bearer {token}"))?;
        let name = HeaderName::from_static("authorization");
        seen_names.insert(name.clone());
        headers.insert(name, value);
    }
    for (header_name, source) in &config.headers_from_env {
        let name =
            validate_streamable_http_header_name(header_name, config.bearer_token_env.is_some())
                .map_err(|_| "provider_header_invalid")?;
        if !seen_names.insert(name.clone()) {
            return Err("provider_header_invalid");
        }
        if source.is_empty() || is_sensitive_env_key(source) {
            return Err("provider_env_forbidden");
        }
        let raw_value = match std::env::var(source) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return Err("provider_env_missing"),
            Err(std::env::VarError::NotUnicode(_)) => return Err("provider_header_invalid"),
        };
        let value = validate_secret_header_value(&raw_value)?;
        headers.insert(name, value);
    }
    Ok(headers)
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct TestHttpOverride {
    pub(crate) domain: String,
    pub(crate) resolved_ips: Option<Vec<IpAddr>>,
    pub(crate) pinned_loopback: Option<SocketAddr>,
    pub(crate) extra_root_cert_der: Option<Vec<u8>>,
}

#[cfg(test)]
static TEST_HTTP_OVERRIDES: std::sync::OnceLock<Mutex<Vec<TestHttpOverride>>> =
    std::sync::OnceLock::new();

#[cfg(test)]
pub(crate) struct TestHttpOverrideGuard {
    domain: String,
    _policy_guard: Option<crate::webcodex_runner::config::ActivePolicyGuard>,
}

#[cfg(test)]
impl Drop for TestHttpOverrideGuard {
    fn drop(&mut self) {
        let mut overrides = TEST_HTTP_OVERRIDES
            .get_or_init(|| Mutex::new(Vec::new()))
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(pos) = overrides.iter().rposition(|o| o.domain == self.domain) {
            overrides.remove(pos);
        }
    }
}

#[cfg(test)]
pub(crate) fn install_test_http_override(override_cfg: TestHttpOverride) -> TestHttpOverrideGuard {
    let domain = override_cfg.domain.clone();
    TEST_HTTP_OVERRIDES
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(override_cfg);
    // Isolate direct Streamable HTTP unit tests from unrelated parallel tests
    // that call `RunnerRuntimeConfig::new` (setting GLOBAL_HOT_RUNNER_POLICY to
    // DenyAll), without overriding any explicit thread-local ActivePolicyGuard.
    let policy_guard = if crate::webcodex_runner::config::has_thread_local_spawn_policy() {
        None
    } else {
        let mut policy = crate::webcodex_runner::config::RunnerPolicy::default();
        policy.egress.mode = webcodex_core::egress_policy::EgressMode::Unrestricted;
        Some(crate::webcodex_runner::config::ActivePolicyGuard::new(
            policy,
        ))
    };
    TestHttpOverrideGuard {
        domain,
        _policy_guard: policy_guard,
    }
}

#[cfg(test)]
fn find_test_override(domain: &str) -> Option<TestHttpOverride> {
    TEST_HTTP_OVERRIDES
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .rev()
        .find(|o| o.domain.eq_ignore_ascii_case(domain))
        .cloned()
}

pub(crate) async fn resolve_and_pin_endpoint(
    raw_url: &str,
    timeout: Duration,
) -> Result<(ValidatedEndpoint, Option<Vec<u8>>), &'static str> {
    resolve_and_pin_endpoint_inner(raw_url, timeout, None).await
}

/// Resolve and pin an endpoint under a full production egress policy. DenyAll
/// rejects before DNS; Allowlist fails closed on an empty allowlist and checks
/// the URL's actual port (never a hardcoded 443).
pub(crate) async fn resolve_and_pin_endpoint_with_policy(
    raw_url: &str,
    timeout: Duration,
    policy: &webcodex_core::egress_policy::EgressPolicy,
) -> Result<(ValidatedEndpoint, Option<Vec<u8>>), &'static str> {
    resolve_and_pin_endpoint_inner(raw_url, timeout, Some(policy)).await
}

/// Resolve and pin an endpoint, optionally enforcing an allowed-hosts allowlist
/// on top of the shared SSRF rules. `Some(&[])` fails closed.
pub(crate) async fn resolve_and_pin_endpoint_with_allowlist(
    raw_url: &str,
    timeout: Duration,
    allowed_hosts: Option<&[String]>,
) -> Result<(ValidatedEndpoint, Option<Vec<u8>>), &'static str> {
    let policy = allowed_hosts.map(|hosts| webcodex_core::egress_policy::EgressPolicy {
        mode: webcodex_core::egress_policy::EgressMode::Allowlist,
        allowed_hosts: hosts
            .iter()
            .map(|pattern| webcodex_core::egress_policy::EgressHostRule::new(pattern, Vec::new()))
            .collect(),
        allow_loopback: false,
        allow_private_ips: false,
        enforce_https_only: true,
        require_kernel_egress_enforcement: false,
    });
    resolve_and_pin_endpoint_inner(raw_url, timeout, policy.as_ref()).await
}

async fn resolve_and_pin_endpoint_inner(
    raw_url: &str,
    timeout: Duration,
    policy: Option<&webcodex_core::egress_policy::EgressPolicy>,
) -> Result<(ValidatedEndpoint, Option<Vec<u8>>), &'static str> {
    let url =
        validate_streamable_http_url_static(raw_url).map_err(|_| "provider_endpoint_blocked")?;
    let port = url
        .port_or_known_default()
        .ok_or("provider_endpoint_blocked")?;
    if let Some(policy) = policy {
        policy_allows_endpoint(policy, &url, port)?;
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => {
            if !ipv4_is_public(ip) {
                return Err("provider_endpoint_blocked");
            }
            Ok((
                ValidatedEndpoint {
                    url,
                    resolver_host: None,
                    pinned_addrs: vec![SocketAddr::new(IpAddr::V4(ip), port)],
                },
                None,
            ))
        }
        Some(Host::Ipv6(ip)) => {
            if !ipv6_is_public(ip) {
                return Err("provider_endpoint_blocked");
            }
            Ok((
                ValidatedEndpoint {
                    url,
                    resolver_host: None,
                    pinned_addrs: vec![SocketAddr::new(IpAddr::V6(ip), port)],
                },
                None,
            ))
        }
        Some(Host::Domain(domain)) => {
            let domain = domain.to_string();
            #[cfg(test)]
            if let Some(test_override) = find_test_override(&domain) {
                if let Some(loopback_addr) = test_override.pinned_loopback {
                    return Ok((
                        ValidatedEndpoint {
                            url,
                            resolver_host: Some(domain),
                            pinned_addrs: vec![loopback_addr],
                        },
                        test_override.extra_root_cert_der,
                    ));
                }
                if let Some(ips) = test_override.resolved_ips {
                    if ips.is_empty() {
                        return Err("provider_dns_failed");
                    }
                    if ips.iter().copied().any(|ip| !ip_is_public(ip)) {
                        return Err("provider_endpoint_blocked");
                    }
                    let mut pinned_addrs = Vec::with_capacity(ips.len());
                    for ip in ips {
                        let addr = SocketAddr::new(ip, port);
                        if !pinned_addrs.contains(&addr) {
                            pinned_addrs.push(addr);
                        }
                    }
                    return Ok((
                        ValidatedEndpoint {
                            url,
                            resolver_host: Some(domain),
                            pinned_addrs,
                        },
                        test_override.extra_root_cert_der,
                    ));
                }
            }

            let resolved = tokio::time::timeout(
                timeout.min(DNS_RESOLUTION_TIMEOUT_CAP),
                tokio::net::lookup_host((domain.as_str(), port)),
            )
            .await
            .map_err(|_| "provider_timeout")?
            .map_err(|_| "provider_dns_failed")?;
            let ips: Vec<IpAddr> = resolved.map(|addr| addr.ip()).collect();
            if ips.is_empty() {
                return Err("provider_dns_failed");
            }
            if ips.iter().copied().any(|ip| !ip_is_public(ip)) {
                return Err("provider_endpoint_blocked");
            }
            let mut pinned_addrs = Vec::with_capacity(ips.len());
            for ip in ips {
                let addr = SocketAddr::new(ip, port);
                if !pinned_addrs.contains(&addr) {
                    pinned_addrs.push(addr);
                }
            }
            Ok((
                ValidatedEndpoint {
                    url,
                    resolver_host: Some(domain),
                    pinned_addrs,
                },
                None,
            ))
        }
        None => Err("provider_endpoint_blocked"),
    }
}

pub(crate) fn build_pinned_http_client(
    endpoint: &ValidatedEndpoint,
    timeout: Duration,
    extra_root_cert_der: Option<&[u8]>,
) -> Result<reqwest::Client, &'static str> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .https_only(true)
        .use_rustls_tls()
        .connect_timeout(timeout.min(Duration::from_secs(15)))
        .pool_max_idle_per_host(1);
    if let Some(host) = endpoint.resolver_host.as_deref() {
        builder = builder.resolve_to_addrs(host, &endpoint.pinned_addrs);
    }
    #[cfg(test)]
    if let Some(der) = extra_root_cert_der {
        let cert =
            reqwest::Certificate::from_der(der).map_err(|_| "provider_http_client_unavailable")?;
        builder = builder.add_root_certificate(cert);
    }
    #[cfg(not(test))]
    let _ = extra_root_cert_der;
    builder
        .build()
        .map_err(|_| "provider_http_client_unavailable")
}

pub(crate) fn start_streamable_http_transport(
    runtime: &tokio::runtime::Runtime,
    client: reqwest::Client,
    endpoint_url: Url,
    secret_headers: HeaderMap,
    reader_fault: Arc<Mutex<TerminalObservation>>,
) -> (StreamableHttpTransport, StreamableHttpHandle) {
    let (outgoing_tx, outgoing_rx) = mpsc::channel::<TxJsonRpcMessage<RoleClient>>(16);
    let (incoming_tx, incoming_rx) =
        mpsc::channel::<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>(32);
    let session_id = Arc::new(Mutex::new(None));
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let handle = StreamableHttpHandle {
        client: client.clone(),
        endpoint_url: endpoint_url.clone(),
        secret_headers: secret_headers.clone(),
        session_id: Arc::clone(&session_id),
        cancel: cancel_tx,
    };
    let worker_fault = Arc::clone(&reader_fault);
    runtime.spawn(async move {
        streamable_http_worker(
            client,
            endpoint_url,
            secret_headers,
            session_id,
            outgoing_rx,
            incoming_tx,
            worker_fault,
            cancel_rx,
        )
        .await;
    });
    (
        StreamableHttpTransport::new(outgoing_tx, incoming_rx, reader_fault),
        handle,
    )
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    let _ = cancel.wait_for(|cancelled| *cancelled).await;
}

#[allow(clippy::too_many_arguments)]
async fn streamable_http_worker(
    client: reqwest::Client,
    endpoint_url: Url,
    secret_headers: HeaderMap,
    session_id: Arc<Mutex<Option<String>>>,
    mut outgoing: mpsc::Receiver<TxJsonRpcMessage<RoleClient>>,
    incoming: mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: Arc<Mutex<TerminalObservation>>,
    mut cancel: watch::Receiver<bool>,
) {
    let initialize_request_id: Arc<Mutex<Option<RequestId>>> = Arc::new(Mutex::new(None));
    let negotiated_protocol_version: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mut unsolicited_window = UnsolicitedWindow::default();
    loop {
        if *cancel.borrow() {
            remember_service_end(&reader_fault);
            return;
        }
        let message = tokio::select! {
            _ = wait_cancelled(&mut cancel) => {
                remember_service_end(&reader_fault);
                return;
            }
            next = outgoing.recv() => match next {
                Some(message) => message,
                None => {
                    remember_service_end(&reader_fault);
                    return;
                }
            }
        };
        let result = dispatch_http_message(
            &client,
            &endpoint_url,
            &secret_headers,
            &session_id,
            &initialize_request_id,
            &negotiated_protocol_version,
            &mut unsolicited_window,
            &incoming,
            &reader_fault,
            &mut cancel,
            message,
        )
        .await;
        if let Err(fault) = result {
            send_http_fault(&incoming, &reader_fault, fault).await;
            return;
        }
    }
}

async fn send_http_fault(
    incoming: &mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: &Mutex<TerminalObservation>,
    fault: ReaderFault,
) {
    remember_terminal_fault(reader_fault, fault);
    let _ = incoming.send(Err(fault)).await;
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_http_message(
    client: &reqwest::Client,
    endpoint_url: &Url,
    secret_headers: &HeaderMap,
    session_id: &Arc<Mutex<Option<String>>>,
    initialize_request_id: &Arc<Mutex<Option<RequestId>>>,
    negotiated_protocol_version: &Arc<Mutex<Option<String>>>,
    unsolicited_window: &mut UnsolicitedWindow,
    incoming: &mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: &Arc<Mutex<TerminalObservation>>,
    cancel: &mut watch::Receiver<bool>,
    message: TxJsonRpcMessage<RoleClient>,
) -> Result<(), ReaderFault> {
    let encoded = serde_json::to_vec(&message).map_err(|_| ReaderFault::HttpError)?;
    if encoded.len() > MCP_GATEWAY_MAX_MESSAGE_BYTES {
        return Err(ReaderFault::TooLarge);
    }
    let (expects_response, pending_request_id, is_initialize) = match &message {
        JsonRpcMessage::Request(request) => {
            let is_init = matches!(&request.request, ClientRequest::InitializeRequest(_));
            if is_init {
                *initialize_request_id
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(request.id.clone());
            }
            (true, Some(request.id.clone()), is_init)
        }
        JsonRpcMessage::Notification(_)
        | JsonRpcMessage::Response(_)
        | JsonRpcMessage::Error(_) => (false, None, false),
    };

    let mut headers = secret_headers.clone();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/json, text/event-stream"),
    );
    headers.insert(
        USER_AGENT,
        HeaderValue::from_static(concat!("webcodex-runner/", env!("CARGO_PKG_VERSION"))),
    );
    if let Some(sid) = session_id.lock().unwrap_or_else(|p| p.into_inner()).clone() {
        let value = HeaderValue::from_str(&sid).map_err(|_| ReaderFault::HttpError)?;
        headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), value);
    }
    if !is_initialize {
        if let Some(version) = negotiated_protocol_version
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
        {
            if let Ok(value) = HeaderValue::from_str(&version) {
                headers.insert(HeaderName::from_static(MCP_PROTOCOL_VERSION_HEADER), value);
            }
        }
    }

    let send_fut = client
        .post(endpoint_url.clone())
        .headers(headers)
        .body(encoded)
        .send();
    let response = tokio::select! {
        _ = wait_cancelled(cancel) => return Err(ReaderFault::Eof),
        res = send_fut => res.map_err(classify_reqwest_error)?,
    };

    let status = response.status();
    if status.is_redirection() {
        return Err(ReaderFault::RedirectBlocked);
    }
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(ReaderFault::HttpAuthFailed);
    }
    if status == reqwest::StatusCode::NOT_FOUND
        && session_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    {
        return Err(ReaderFault::Eof);
    }
    if status == reqwest::StatusCode::ACCEPTED || status == reqwest::StatusCode::NO_CONTENT {
        if expects_response {
            return Err(ReaderFault::HttpError);
        }
        return Ok(());
    }
    if !status.is_success() {
        return Err(ReaderFault::HttpError);
    }

    if let Some(raw_sid) = response.headers().get(MCP_SESSION_ID_HEADER) {
        let sid = raw_sid.to_str().map_err(|_| ReaderFault::HttpError)?.trim();
        if sid.is_empty()
            || sid.len() > MAX_SESSION_ID_BYTES
            || !sid.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
            return Err(ReaderFault::HttpError);
        }
        let mut slot = session_id.lock().unwrap_or_else(|p| p.into_inner());
        if is_initialize {
            *slot = Some(sid.to_string());
        } else if slot.as_deref() != Some(sid) {
            return Err(ReaderFault::HttpError);
        }
    }

    let media_type = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|raw| {
            raw.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        });

    if !expects_response && media_type.is_none() {
        // Some Streamable HTTP servers return 200 OK with empty body for notifications.
        let body = read_bounded_http_body(response, cancel, 1024).await?;
        if body.is_empty() {
            return Ok(());
        }
        return Err(ReaderFault::HttpError);
    }

    match media_type.as_deref() {
        Some("application/json") => {
            let body =
                read_bounded_http_body(response, cancel, MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES)
                    .await?;
            if body.is_empty() {
                if expects_response {
                    return Err(ReaderFault::Eof);
                }
                return Ok(());
            }
            let got_reply = handle_json_payload(
                &body,
                is_initialize,
                pending_request_id.as_ref(),
                initialize_request_id,
                negotiated_protocol_version,
                unsolicited_window,
                incoming,
                reader_fault,
            )
            .await?;
            if expects_response && !got_reply {
                return Err(ReaderFault::Malformed);
            }
            Ok(())
        }
        Some("text/event-stream") => {
            let got_reply = read_bounded_sse_response(
                response,
                cancel,
                is_initialize,
                pending_request_id.as_ref(),
                initialize_request_id,
                negotiated_protocol_version,
                unsolicited_window,
                incoming,
                reader_fault,
            )
            .await?;
            if expects_response && !got_reply {
                return Err(ReaderFault::Eof);
            }
            Ok(())
        }
        _ => Err(ReaderFault::HttpError),
    }
}

fn classify_reqwest_error(error: reqwest::Error) -> ReaderFault {
    if error.is_redirect() {
        return ReaderFault::RedirectBlocked;
    }
    if error.is_body() {
        return ReaderFault::Eof;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    while let Some(current) = source {
        let lower = current.to_string().to_ascii_lowercase();
        if lower.contains("close_notify") || lower.contains("unexpected eof") {
            return ReaderFault::Eof;
        }
        if lower.contains("certificate")
            || lower.contains("webpki")
            || lower.contains("unknownissuer")
            || lower.contains("notvalidforname")
            || lower.contains("handshake")
            || (error.is_connect() && (lower.contains("tls") || lower.contains("rustls")))
        {
            return ReaderFault::TlsFailed;
        }
        source = current.source();
    }
    ReaderFault::Eof
}

async fn read_bounded_http_body(
    mut response: reqwest::Response,
    cancel: &mut watch::Receiver<bool>,
    max_bytes: usize,
) -> Result<Vec<u8>, ReaderFault> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(ReaderFault::TooLarge);
        }
    }
    let mut body = Vec::new();
    loop {
        let next = tokio::select! {
            _ = wait_cancelled(cancel) => return Err(ReaderFault::Eof),
            chunk = response.chunk() => chunk.map_err(classify_reqwest_error)?,
        };
        let Some(chunk) = next else {
            return Ok(body);
        };
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ReaderFault::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_json_payload(
    raw: &[u8],
    is_initialize: bool,
    pending_request_id: Option<&RequestId>,
    initialize_request_id: &Arc<Mutex<Option<RequestId>>>,
    negotiated_protocol_version: &Arc<Mutex<Option<String>>>,
    unsolicited_window: &mut UnsolicitedWindow,
    incoming: &mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: &Arc<Mutex<TerminalObservation>>,
) -> Result<bool, ReaderFault> {
    if raw.len() > MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES {
        return Err(ReaderFault::TooLarge);
    }
    let value: Value = serde_json::from_slice(raw).map_err(|_| ReaderFault::Malformed)?;
    if !value.is_object() {
        return Err(ReaderFault::Malformed);
    }
    if is_provider_notification(&value) || provider_request_id(&value).is_some() {
        if unsolicited_window.exceeded(Instant::now()) {
            return Err(ReaderFault::NotificationFlood);
        }
    } else {
        unsolicited_window.reset();
    }
    validate_initialize_response_version(&value, initialize_request_id)?;
    let is_matching_reply = matches_pending_response(&value, pending_request_id);
    if is_initialize && is_matching_reply {
        if let Some(version) = value
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str)
        {
            if ProtocolVersion::KNOWN_VERSIONS
                .iter()
                .any(|known| known.as_str() == version && known.has_initialize())
            {
                *negotiated_protocol_version
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(version.to_string());
            }
        }
    }
    let message: RxJsonRpcMessage<RoleClient> =
        serde_json::from_value(value).map_err(|_| ReaderFault::Malformed)?;
    if incoming.send(Ok(message)).await.is_err() {
        remember_service_end(reader_fault);
        return Err(ReaderFault::Eof);
    }
    Ok(is_matching_reply)
}

fn matches_pending_response(value: &Value, pending_request_id: Option<&RequestId>) -> bool {
    let Some(expected_id) = pending_request_id else {
        return false;
    };
    if value.get("method").is_some()
        || (value.get("result").is_none() && value.get("error").is_none())
    {
        return false;
    }
    let Some(actual_id) = value
        .get("id")
        .and_then(|id| serde_json::from_value::<RequestId>(id.clone()).ok())
    else {
        return false;
    };
    &actual_id == expected_id
}

#[derive(Default)]
struct BoundedSseParser {
    pending_line: Vec<u8>,
    last_was_cr: bool,
    started: bool,
    event_type: Option<String>,
    data_lines: Vec<String>,
    data_bytes: usize,
    total_bytes: usize,
    line_count: usize,
    event_count: usize,
}

impl BoundedSseParser {
    fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, ReaderFault> {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if self.total_bytes > MAX_SSE_RESPONSE_BYTES {
            return Err(ReaderFault::TooLarge);
        }
        let mut events = Vec::new();
        for &byte in chunk {
            if self.last_was_cr {
                self.last_was_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }
            if byte == b'\r' {
                self.last_was_cr = true;
                self.process_line(&mut events)?;
            } else if byte == b'\n' {
                self.process_line(&mut events)?;
            } else {
                if self.pending_line.len() > MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES + 64 {
                    return Err(ReaderFault::TooLarge);
                }
                self.pending_line.push(byte);
            }
        }
        Ok(events)
    }

    fn finish(&mut self) -> Result<Vec<Vec<u8>>, ReaderFault> {
        let mut events = Vec::new();
        if !self.pending_line.is_empty() {
            self.process_line(&mut events)?;
        }
        if let Some(payload) = self.flush_event()? {
            events.push(payload);
        }
        Ok(events)
    }

    fn process_line(&mut self, events: &mut Vec<Vec<u8>>) -> Result<(), ReaderFault> {
        self.line_count += 1;
        if self.line_count > MAX_SSE_LINES_PER_RESPONSE {
            return Err(ReaderFault::NotificationFlood);
        }
        let raw = std::mem::take(&mut self.pending_line);
        let mut line = String::from_utf8(raw).map_err(|_| ReaderFault::Malformed)?;
        if !self.started {
            self.started = true;
            if let Some(stripped) = line.strip_prefix('\u{feff}') {
                line = stripped.to_string();
            }
        }
        if line.is_empty() {
            if let Some(payload) = self.flush_event()? {
                events.push(payload);
            }
            return Ok(());
        }
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((field, rest)) => (field, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line.as_str(), ""),
        };
        match field {
            "event" => {
                if value.len() > 64 {
                    return Err(ReaderFault::Malformed);
                }
                self.event_type = Some(value.to_string());
            }
            "data" => {
                let extra = value.len() + usize::from(!self.data_lines.is_empty());
                if self.data_bytes.saturating_add(extra) > MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES {
                    return Err(ReaderFault::TooLarge);
                }
                self.data_bytes += extra;
                self.data_lines.push(value.to_string());
            }
            "id" | "retry" => {}
            _ => {}
        }
        Ok(())
    }

    fn flush_event(&mut self) -> Result<Option<Vec<u8>>, ReaderFault> {
        let event_type = self.event_type.take();
        let data_lines = std::mem::take(&mut self.data_lines);
        self.data_bytes = 0;
        if data_lines.is_empty() {
            return Ok(None);
        }
        self.event_count += 1;
        if self.event_count > MAX_SSE_EVENTS_PER_RESPONSE {
            return Err(ReaderFault::NotificationFlood);
        }
        let is_message = event_type
            .as_deref()
            .is_none_or(|kind| kind.is_empty() || kind == "message");
        if !is_message {
            return Ok(None);
        }
        let joined = data_lines.join("\n");
        if joined.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(joined.into_bytes()))
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_bounded_sse_response(
    mut response: reqwest::Response,
    cancel: &mut watch::Receiver<bool>,
    is_initialize: bool,
    pending_request_id: Option<&RequestId>,
    initialize_request_id: &Arc<Mutex<Option<RequestId>>>,
    negotiated_protocol_version: &Arc<Mutex<Option<String>>>,
    unsolicited_window: &mut UnsolicitedWindow,
    incoming: &mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: &Arc<Mutex<TerminalObservation>>,
) -> Result<bool, ReaderFault> {
    let mut parser = BoundedSseParser::default();
    let mut got_reply = false;
    loop {
        let next = tokio::select! {
            _ = wait_cancelled(cancel) => return Err(ReaderFault::Eof),
            chunk = response.chunk() => chunk.map_err(classify_reqwest_error)?,
        };
        let Some(chunk) = next else {
            break;
        };
        for payload in parser.feed(&chunk)? {
            if handle_json_payload(
                &payload,
                is_initialize,
                pending_request_id,
                initialize_request_id,
                negotiated_protocol_version,
                unsolicited_window,
                incoming,
                reader_fault,
            )
            .await?
            {
                got_reply = true;
            }
        }
        if got_reply && pending_request_id.is_some() {
            return Ok(true);
        }
    }
    for payload in parser.finish()? {
        if handle_json_payload(
            &payload,
            is_initialize,
            pending_request_id,
            initialize_request_id,
            negotiated_protocol_version,
            unsolicited_window,
            incoming,
            reader_fault,
        )
        .await?
        {
            got_reply = true;
        }
    }
    Ok(got_reply)
}

pub(crate) fn mark_http_service_started(fault: &Mutex<TerminalObservation>) {
    mark_service_started(fault);
}

#[cfg(test)]
#[path = "mcp_gateway_http_tests.rs"]
mod tests;
