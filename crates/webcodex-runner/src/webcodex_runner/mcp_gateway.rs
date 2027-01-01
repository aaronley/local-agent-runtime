//! Persistent Runner-owned stdio and Streamable HTTP MCP providers for the
//! built-in MCP gateway.
//!
//! Each configured provider has one process-lifetime logical identity. Its
//! connection is initialized lazily and reused while healthy. A fatal protocol/
//! transport failure retires only that connection: the failed request is never
//! replayed, while a later explicit request may establish a fresh connection
//! under the same provider identity and revalidate tool schema before dispatch.

use super::config::{McpGatewayConfig, McpGatewayProviderConfig, MCP_GATEWAY_MAX_CWD_BYTES};
use super::mcp_gateway_http::{
    build_pinned_http_client, mark_http_service_started, resolve_and_pin_endpoint_with_policy,
    resolve_streamable_http_headers, start_streamable_http_transport, StreamableHttpHandle,
};
#[cfg(windows)]
use super::shell::env_keys_equal;
use super::shell::is_sensitive_env_key;
use rmcp::model::{
    CallToolRequestParams, ClientCapabilities, ClientConfig, ClientRequest, ContentBlock,
    Implementation, JsonRpcMessage, ProtocolVersion, RequestId,
};
use rmcp::service::{
    ClientCacheConfig, RoleClient, RunningService, RxJsonRpcMessage, ServiceError, TxJsonRpcMessage,
};
use rmcp::transport::Transport;
use rmcp::ServiceExt;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use webcodex_core::mcp_gateway::{
    validate_json_value, validate_request, validate_tool_result,
    validate_tools_with_description_limit, McpGatewayContent, McpGatewayDispatchState,
    McpGatewayProvider, McpGatewayProviderDiagnostics, McpGatewayProviderPhase,
    McpGatewayProviderState, McpGatewayRequest, McpGatewayResponse, McpGatewayResponsePayload,
    McpGatewayTool, McpGatewayToolResult, McpGatewayTransportKind, MCP_GATEWAY_MAX_MESSAGE_BYTES,
    MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES, MCP_GATEWAY_MAX_RESULT_BYTES,
    MCP_GATEWAY_MAX_TOOL_COUNT,
};
use webcodex_process::ManagedChild;
const MCP_GATEWAY_MAX_IGNORED_NOTIFICATIONS: usize = 32;
const MCP_GATEWAY_MAX_TOOLS_LIST_PAGES: usize = 8;
// Limit bursts, not lifetime totals: an idle provider may ping indefinitely.
const MCP_GATEWAY_UNSOLICITED_WINDOW: Duration = Duration::from_secs(5);
const MCP_GATEWAY_MAX_PROVIDER_REQUEST_ID_BYTES: usize = 256;
pub(crate) struct McpGatewayManager {
    state: RwLock<McpGatewayState>,
    stopping: AtomicBool,
}

struct McpGatewayState {
    providers: BTreeMap<String, Arc<ProviderEntry>>,
    request_timeout: Duration,
    max_tool_description_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct McpGatewayReloadSummary {
    pub(crate) preserved: usize,
    pub(crate) replaced: usize,
    pub(crate) added: usize,
    pub(crate) removed: usize,
}

struct ProviderEntry {
    config: McpGatewayProviderConfig,
    instance_id: String,
    accepting_requests: AtomicBool,
    session: Mutex<Option<ProviderConnection>>,
    diagnostics: Arc<Mutex<ProviderObservation>>,
}
/// One coherent snapshot and a terminal signal belonging only to its generation.
// Transport threads never mutate the phase or a later generation's snapshot.
struct ProviderObservation {
    snapshot: McpGatewayProviderDiagnostics,
    reader_fault: Option<Arc<Mutex<TerminalObservation>>>,
}

#[derive(Clone, Copy)]
enum ProviderFailureStage {
    Spawn,
    Initialize,
    ToolsList,
    ToolsCall,
    Idle,
}

impl ProviderFailureStage {
    fn as_str(self) -> &'static str {
        match self {
            Self::Spawn => "spawn",
            Self::Initialize => "initialize",
            Self::ToolsList => "tools_list",
            Self::ToolsCall => "tools_call",
            Self::Idle => "idle",
        }
    }

    fn during(phase: McpGatewayProviderPhase) -> Self {
        match phase {
            McpGatewayProviderPhase::Configured
            | McpGatewayProviderPhase::Spawning
            | McpGatewayProviderPhase::Spawned => Self::Spawn,
            McpGatewayProviderPhase::Initializing => Self::Initialize,
            McpGatewayProviderPhase::Listing => Self::ToolsList,
            McpGatewayProviderPhase::Calling => Self::ToolsCall,
            _ => Self::Idle,
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupFault {
    MissingStdin,
    MissingStdout,
    MissingStderr,
    RuntimeBuild,
    MissingPeerInfo,
}

enum ProviderBackend {
    Stdio(ManagedChild),
    StreamableHttp(StreamableHttpHandle),
}

struct ProviderConnection {
    // The RMCP service is dropped before its runtime and backend. ManagedChild
    // remains the sole owner of STDIO process-tree termination and reaping.
    // Both `client` and `runtime` are wrapped in `Option` so `terminate()` /
    // `Drop` can shut down the owned Tokio runtime safely even when called from
    // inside an outer Tokio `block_on` context.
    client: Option<RunningService<RoleClient, ClientConfig>>,
    runtime: Option<tokio::runtime::Runtime>,
    backend: ProviderBackend,
    reader_fault: Arc<Mutex<TerminalObservation>>,
    diagnostics: Arc<Mutex<ProviderObservation>>,
    terminated: bool,
}

struct ProviderTransport {
    outgoing: tokio::sync::mpsc::Sender<TxJsonRpcMessage<RoleClient>>,
    incoming: tokio::sync::mpsc::Receiver<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: Arc<Mutex<TerminalObservation>>,
}
// The slot is owned by one connection attempt. All phase changes and
// terminal publication serialize on this lock (diagnostics -> slot).
pub(crate) struct TerminalObservation {
    stage: ProviderFailureStage,
    first: Option<(ProviderFailureStage, &'static str)>,
    service_started: bool,
    service_ended: bool,
    retiring: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ReaderFault {
    Malformed,
    TooLarge,
    Io,
    Eof,
    Stdin,
    NotificationFlood,
    UnsupportedProtocolVersion,
    TlsFailed,
    RedirectBlocked,
    HttpAuthFailed,
    HttpError,
}

struct ProviderFailure {
    code: &'static str,
    dispatch_state: McpGatewayDispatchState,
    fatal: bool,
    detail: Option<String>,
}

impl ProviderFailure {
    fn before_send(code: &'static str) -> Self {
        Self {
            code,
            dispatch_state: McpGatewayDispatchState::NotStarted,
            fatal: true,
            detail: None,
        }
    }

    fn after_send(code: &'static str) -> Self {
        Self {
            code,
            dispatch_state: McpGatewayDispatchState::OutcomeUnknown,
            fatal: true,
            detail: None,
        }
    }

    fn completed(code: &'static str) -> Self {
        Self {
            code,
            dispatch_state: McpGatewayDispatchState::Completed,
            // A correlated JSON-RPC response proves this request-response
            // exchange completed. Result-level V1 incompatibility must not
            // poison the whole provider instance; only transport/protocol
            // failures that lose correlation retire the session.
            fatal: false,
            detail: None,
        }
    }

    fn with_detail(mut self, mut detail: String) -> Self {
        if detail.len() > 512 {
            let mut end = 512;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
        }
        self.detail = Some(detail);
        self
    }

    fn not_started(code: &'static str) -> Self {
        Self {
            code,
            dispatch_state: McpGatewayDispatchState::NotStarted,
            fatal: false,
            detail: None,
        }
    }

    fn preflight(mut error: Self) -> Self {
        // A schema preflight may itself have been dispatched upstream, but the
        // model-requested effectful tools/call has definitely not started.
        error.dispatch_state = McpGatewayDispatchState::NotStarted;
        error
    }

    fn effect_outcome(mut error: Self) -> Self {
        // The provider exchange may be correlated even when its result is
        // unusable. Do not imply the effect is known; preserve connection
        // retirement independently of this public execution state.
        if error.dispatch_state == McpGatewayDispatchState::Completed {
            error.dispatch_state = McpGatewayDispatchState::OutcomeUnknown;
        }
        error
    }

    fn rpc_error() -> Self {
        Self {
            code: "provider_rpc_error",
            dispatch_state: McpGatewayDispatchState::Completed,
            fatal: false,
            detail: None,
        }
    }
}

impl McpGatewayManager {
    pub(crate) fn new(config: &McpGatewayConfig) -> Self {
        let providers = config
            .providers
            .iter()
            .cloned()
            .map(|provider| (provider.id.clone(), Arc::new(ProviderEntry::new(provider))))
            .collect();
        Self {
            state: RwLock::new(McpGatewayState {
                providers,
                request_timeout: Duration::from_secs(config.request_timeout_secs.clamp(1, 120)),
                max_tool_description_bytes: config.max_tool_description_bytes,
            }),
            stopping: AtomicBool::new(false),
        }
    }

    /// Exact process-lifetime provider inventory projected in normal Runner
    /// registration. Reading it does not start a provider process and does not
    /// expose executable, argv, environment, PID, stderr, or secret material.
    /// Retire the live session bound to one provider target after secret-lease
    /// revocation. Returns the number of retired sessions.
    pub(crate) fn retire_secret_lease_target(&self, target_id: &str) -> u32 {
        let state = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.providers.get(target_id) {
            Some(entry) => {
                entry.retire_connection_nonblocking();
                1
            }
            None => 0,
        }
    }

    pub(crate) fn provider_inventory(&self) -> Vec<McpGatewayProvider> {
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .providers
            .values()
            .map(|provider| provider.advertisement())
            .collect()
    }

    /// Atomically replace the configured provider set without retargeting any
    /// exact provider identity. Providers whose complete local config is
    /// unchanged retain their instance id and live connection. Changed/new
    /// providers receive fresh instance ids; removed/replaced connections are
    /// retired after the new routing snapshot is committed.
    pub(crate) fn apply_config_candidate(
        &self,
        config: &McpGatewayConfig,
    ) -> Result<McpGatewayReloadSummary, &'static str> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err("mcp_gateway_stopping");
        }
        let mut retired = Vec::new();
        let summary;
        {
            let mut state = self
                .state
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if self.stopping.load(Ordering::SeqCst) {
                return Err("mcp_gateway_stopping");
            }
            let mut current = std::mem::take(&mut state.providers);
            let mut next = BTreeMap::new();
            let mut preserved = 0usize;
            let mut replaced = 0usize;
            let mut added = 0usize;
            for provider_config in &config.providers {
                match current.remove(&provider_config.id) {
                    Some(existing) if existing.config == *provider_config => {
                        preserved += 1;
                        next.insert(provider_config.id.clone(), existing);
                    }
                    Some(existing) => {
                        replaced += 1;
                        existing.accepting_requests.store(false, Ordering::SeqCst);
                        retired.push(existing);
                        next.insert(
                            provider_config.id.clone(),
                            Arc::new(ProviderEntry::new(provider_config.clone())),
                        );
                    }
                    None => {
                        added += 1;
                        next.insert(
                            provider_config.id.clone(),
                            Arc::new(ProviderEntry::new(provider_config.clone())),
                        );
                    }
                }
            }
            let removed = current.len();
            for existing in current.into_values() {
                existing.accepting_requests.store(false, Ordering::SeqCst);
                retired.push(existing);
            }
            state.providers = next;
            state.request_timeout = Duration::from_secs(config.request_timeout_secs.clamp(1, 120));
            state.max_tool_description_bytes = config.max_tool_description_bytes;
            summary = McpGatewayReloadSummary {
                preserved,
                replaced,
                added,
                removed,
            };
        }
        for provider in retired {
            provider.retire_connection_nonblocking();
        }
        Ok(summary)
    }

    pub(crate) fn handle(&self, request: McpGatewayRequest) -> McpGatewayResponse {
        if self.stopping.load(Ordering::SeqCst) {
            return bridge_error(
                McpGatewayDispatchState::NotStarted,
                "runner_stopping",
                "Runner is stopping; provider request was not started",
            );
        }
        if validate_request(&request).is_err() {
            return bridge_error(
                McpGatewayDispatchState::NotStarted,
                "invalid_bridge_request",
                "Bridge request failed bounded validation",
            );
        }
        match request {
            McpGatewayRequest::ProviderStatus {
                provider_id,
                provider_instance_id,
                include_diagnostics,
                allow_remote_diagnostics,
            } => {
                let Some((provider, _, _)) =
                    self.exact_provider(&provider_id, &provider_instance_id)
                else {
                    return stale_provider();
                };
                let (state, snapshot) = provider.status_snapshot();
                let emit_diagnostics = include_diagnostics
                    && (provider.config.transport != McpGatewayTransportKind::StreamableHttp
                        || allow_remote_diagnostics);
                McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
                    state,
                    diagnostics: emit_diagnostics.then_some(snapshot),
                })
            }
            McpGatewayRequest::ToolsList {
                provider_id,
                provider_instance_id,
            } => {
                let Some((provider, timeout, max_description_bytes)) =
                    self.exact_provider(&provider_id, &provider_instance_id)
                else {
                    return stale_provider();
                };
                match provider.with_connection(
                    timeout,
                    || self.check_provider_admission(&provider_id, &provider_instance_id),
                    |connection, timeout| connection.tools_list(timeout, max_description_bytes),
                ) {
                    Ok(tools) => {
                        McpGatewayResponse::success(McpGatewayResponsePayload::Tools { tools })
                    }
                    Err(error) => provider_failure_response(error),
                }
            }
            McpGatewayRequest::ToolsCall {
                provider_id,
                provider_instance_id,
                name,
                arguments,
                expected_schema,
                allow_resource_links,
                allow_embedded_resources,
            } => {
                let Some((provider, timeout, max_description_bytes)) =
                    self.exact_provider(&provider_id, &provider_instance_id)
                else {
                    return stale_provider();
                };
                match provider.with_connection(
                    timeout,
                    || self.check_provider_admission(&provider_id, &provider_instance_id),
                    |connection, timeout| {
                        let started = Instant::now();
                        let tools = connection
                            .tools_list(timeout, max_description_bytes)
                            .map_err(ProviderFailure::preflight)?;
                        let Some(current) = tools.iter().find(|tool| tool.name == name) else {
                            return Err(ProviderFailure::not_started("provider_tool_missing"));
                        };
                        if current.schema_observation() != expected_schema {
                            return Err(ProviderFailure::not_started("provider_schema_changed"));
                        }
                        let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
                            return Err(ProviderFailure::not_started("provider_timeout"));
                        };
                        if remaining.is_zero() {
                            return Err(ProviderFailure::not_started("provider_timeout"));
                        }
                        self.commit_provider_dispatch(&provider)?;
                        connection
                            .tools_call(
                                &name,
                                arguments,
                                remaining,
                                allow_resource_links,
                                allow_embedded_resources,
                            )
                            .map_err(ProviderFailure::effect_outcome)
                    },
                ) {
                    Ok(result) => {
                        McpGatewayResponse::success(McpGatewayResponsePayload::ToolResult {
                            result,
                        })
                    }
                    Err(error) => provider_failure_response(error),
                }
            }
        }
    }

    fn check_provider_admission(
        &self,
        provider_id: &str,
        provider_instance_id: &str,
    ) -> Result<(), ProviderFailure> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(ProviderFailure::not_started("runner_stopping"));
        }
        self.exact_provider(provider_id, provider_instance_id)
            .map(|_| ())
            .ok_or_else(|| ProviderFailure::not_started("stale_provider"))
    }

    fn commit_provider_dispatch(&self, provider: &ProviderEntry) -> Result<(), ProviderFailure> {
        if self.stopping.load(Ordering::SeqCst) {
            return Err(ProviderFailure::not_started("runner_stopping"));
        }
        // Config replacement flips this bit while still holding the routing
        // write lock. This SeqCst load is the effect-dispatch linearization
        // point: earlier retirement fences the call; later retirement is
        // ordered after this request was admitted for dispatch.
        if !provider.accepting_requests.load(Ordering::SeqCst) {
            return Err(ProviderFailure::not_started("stale_provider"));
        }
        Ok(())
    }

    fn exact_provider(
        &self,
        provider_id: &str,
        provider_instance_id: &str,
    ) -> Option<(Arc<ProviderEntry>, Duration, usize)> {
        let state = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let provider = state.providers.get(provider_id)?;
        if provider.instance_id != provider_instance_id {
            return None;
        }
        Some((
            Arc::clone(provider),
            provider.request_timeout(state.request_timeout),
            state.max_tool_description_bytes,
        ))
    }

    pub(crate) fn shutdown(&self) {
        if self.stopping.swap(true, Ordering::SeqCst) {
            return;
        }
        let providers = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .providers
            .values()
            .cloned()
            .collect::<Vec<_>>();
        for provider in providers {
            provider.shutdown_connection();
        }
    }
}

impl Drop for McpGatewayManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ProviderEntry {
    fn new(config: McpGatewayProviderConfig) -> Self {
        let diagnostic_transport = (config.transport == McpGatewayTransportKind::StreamableHttp)
            .then_some(McpGatewayTransportKind::StreamableHttp);
        Self {
            config,
            instance_id: uuid::Uuid::new_v4().simple().to_string(),
            accepting_requests: AtomicBool::new(true),
            session: Mutex::new(None),
            diagnostics: Arc::new(Mutex::new(ProviderObservation {
                snapshot: McpGatewayProviderDiagnostics {
                    transport: diagnostic_transport,
                    connection_generation: Some(0),
                    ..Default::default()
                },
                reader_fault: None,
            })),
        }
    }

    fn retire_connection_nonblocking(&self) {
        self.accepting_requests.store(false, Ordering::SeqCst);
        match self.session.try_lock() {
            Ok(mut session) => {
                drop(session.take());
                self.mark_retired();
            }
            Err(TryLockError::WouldBlock) => {
                // An already-dispatched request owns the connection. Do not
                // interrupt it or block config reload; once that request drops
                // the last Arc<ProviderEntry>, the old connection is retired.
            }
            Err(TryLockError::Poisoned(poisoned)) => {
                let mut session = poisoned.into_inner();
                drop(session.take());
                self.mark_retired();
            }
        }
    }

    fn shutdown_connection(&self) {
        let mut session = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        drop(session.take());
        self.mark_retired();
    }

    fn diagnostics_snapshot(&self) -> McpGatewayProviderDiagnostics {
        let observation = self.diagnostics.lock().unwrap_or_else(|p| p.into_inner());
        let mut snapshot = observation.snapshot.clone();
        if let Some(fault) = &observation.reader_fault {
            let slot = fault.lock().unwrap_or_else(|p| p.into_inner());
            project_terminal(&mut snapshot, slot.first);
        }
        snapshot
    }

    fn update_diagnostics(&self, update: impl FnOnce(&mut McpGatewayProviderDiagnostics)) {
        update_provider_diagnostics(&self.diagnostics, update);
    }

    fn mark_retired(&self) {
        self.update_diagnostics(|diagnostics| {
            // Retiring an identity does not establish OS process exit.
            retire_provider_snapshot(diagnostics, false);
        });
    }

    fn advertisement(&self) -> McpGatewayProvider {
        McpGatewayProvider {
            provider_id: self.config.id.clone(),
            provider_instance_id: self.instance_id.clone(),
            name: self.config.name.clone(),
        }
    }

    fn request_timeout(&self, default: Duration) -> Duration {
        self.config
            .timeout_secs
            .map(Duration::from_secs)
            .unwrap_or(default)
    }

    /// Passive: no protocol I/O, startup or reconnect. The busy path
    /// returns a single coherent last-observed snapshot.
    fn status_snapshot(&self) -> (McpGatewayProviderState, McpGatewayProviderDiagnostics) {
        let mut session = match self.session.try_lock() {
            Ok(session) => session,
            Err(TryLockError::WouldBlock) => {
                return (McpGatewayProviderState::Busy, self.diagnostics_snapshot())
            }
            Err(TryLockError::Poisoned(_)) => {
                let mut snapshot = self.diagnostics_snapshot();
                if !matches!(
                    snapshot.phase,
                    McpGatewayProviderPhase::Failed | McpGatewayProviderPhase::Retired
                ) {
                    apply_failure(
                        &mut snapshot,
                        ProviderFailureStage::Idle,
                        "provider_unavailable",
                        true,
                    );
                }
                if snapshot.connection_generation == Some(0) {
                    snapshot.phase = McpGatewayProviderPhase::Retired;
                }
                return (McpGatewayProviderState::ConnectionRetired, snapshot);
            }
        };
        if let Some(connection) = session.as_mut() {
            match connection.observe_child() {
                None => {
                    let mut snapshot = self.diagnostics_snapshot();
                    if !self.accepting_requests.load(Ordering::SeqCst) {
                        snapshot.phase = McpGatewayProviderPhase::Retired;
                        snapshot.transport_connected = false;
                        snapshot.protocol_initialized = false;
                        snapshot.tools_discovered = false;
                        return (McpGatewayProviderState::ConnectionRetired, snapshot);
                    }
                    let state = if snapshot.transport_connected {
                        McpGatewayProviderState::Healthy
                    } else {
                        McpGatewayProviderState::ConnectionRetired
                    };
                    return (state, snapshot);
                }
                Some(_) => {
                    drop(session.take());
                    self.mark_retired();
                }
            }
        }
        // Derive the coarse state from the same snapshot, not a second
        // lifecycle cache that can race with retirement or initialization.
        let mut snapshot = self.diagnostics_snapshot();
        if !self.accepting_requests.load(Ordering::SeqCst)
            && snapshot.phase == McpGatewayProviderPhase::Configured
        {
            snapshot.phase = McpGatewayProviderPhase::Retired;
        }
        let state = if snapshot.phase == McpGatewayProviderPhase::Configured {
            McpGatewayProviderState::NeverStarted
        } else {
            McpGatewayProviderState::ConnectionRetired
        };
        (state, snapshot)
    }

    fn with_connection<T>(
        &self,
        timeout: Duration,
        admission_check: impl Fn() -> Result<(), ProviderFailure>,
        operation: impl FnOnce(&mut ProviderConnection, Duration) -> Result<T, ProviderFailure>,
    ) -> Result<T, ProviderFailure> {
        let started = Instant::now();
        let admission_budget = timeout.min(Duration::from_secs(2));
        let mut session = loop {
            admission_check()?;
            match self.session.try_lock() {
                Ok(session) => break session,
                Err(TryLockError::WouldBlock) => {
                    let Some(remaining) = admission_budget
                        .checked_sub(started.elapsed())
                        .filter(|remaining| !remaining.is_zero())
                    else {
                        return Err(ProviderFailure::not_started("provider_busy"));
                    };
                    std::thread::sleep(remaining.min(Duration::from_millis(10)));
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Err(ProviderFailure::before_send("provider_unavailable"));
                }
            }
        };
        admission_check()?;
        // Only a new explicit request can replace a terminal idle
        // connection. This is not replay of any previous request.
        if let Some(connection) = session.as_mut() {
            let observed_failure = connection.observe_child();
            if observed_failure.is_some() || terminal_fault(&connection.reader_fault).is_some() {
                drop(session.take());
            }
        }
        admission_check()?;
        let remaining = timeout
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| ProviderFailure::not_started("provider_busy"))?;
        if session.is_none() {
            let mut observation = self.diagnostics.lock().unwrap_or_else(|p| p.into_inner());
            let generation = observation
                .snapshot
                .connection_generation
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(|| ProviderFailure::not_started("provider_unavailable"))?;
            let diagnostic_transport = (self.config.transport
                == McpGatewayTransportKind::StreamableHttp)
                .then_some(McpGatewayTransportKind::StreamableHttp);
            observation.snapshot = McpGatewayProviderDiagnostics {
                phase: McpGatewayProviderPhase::Spawning,
                transport: diagnostic_transport,
                connection_generation: Some(generation),
                last_successful_call_unix_ms: observation.snapshot.last_successful_call_unix_ms,
                last_successful_call_generation: observation
                    .snapshot
                    .last_successful_call_generation,
                ..McpGatewayProviderDiagnostics::default()
            };
            observation.reader_fault = None;
            drop(observation);
            match ProviderConnection::connect(
                &self.config,
                remaining,
                Arc::clone(&self.diagnostics),
            ) {
                Ok(connection) => {
                    *session = Some(connection);
                }
                Err(mut error) => {
                    // Partial setup already recorded its cause before cleanup.
                    // Only pre-child failures reach here without a failed snapshot.
                    let snapshot = self.diagnostics_snapshot();
                    if !matches!(
                        snapshot.phase,
                        McpGatewayProviderPhase::Failed | McpGatewayProviderPhase::Retired
                    ) {
                        let stage = ProviderFailureStage::during(snapshot.phase);
                        record_provider_failure(&self.diagnostics, stage, error.code, true);
                    }
                    // A failed setup is not proof that a spawned child exited.
                    // Initialization is provider lifecycle setup, not the
                    // requested tools/list or tools/call. Even if initialize
                    // reached the child, the caller's operation did not. A
                    // later explicit request may attempt a fresh connection.
                    error.dispatch_state = McpGatewayDispatchState::NotStarted;
                    return Err(error);
                }
            }
        }
        let Some(remaining) = timeout
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
        else {
            if let Some(mut connection) = session.take() {
                connection.record_failure(ProviderFailureStage::Idle, "provider_timeout", true);
                connection.terminate();
            } else {
                self.mark_retired();
            }
            return Err(ProviderFailure::before_send("provider_timeout"));
        };
        admission_check()?;
        let result = operation(
            session.as_mut().expect("provider connection initialized"),
            remaining,
        );
        if result.as_ref().is_err_and(|error| error.fatal) {
            // Retire only the desynchronized connection. Never replay the
            // failed request here; a later explicit request may spawn a fresh
            // connection under the same logical provider identity.
            if let Some(mut connection) = session.take() {
                connection.terminate();
            }
        }
        result
    }
}
fn resolve_provider_environment(
    config: &McpGatewayProviderConfig,
) -> Result<Vec<(String, std::ffi::OsString)>, ProviderFailure> {
    let mut resolved = Vec::with_capacity(config.env_from_env.len() + usize::from(cfg!(windows)));
    #[cfg(windows)]
    if !config
        .env_from_env
        .keys()
        .any(|destination| env_keys_equal(destination, "SYSTEMROOT"))
    {
        // Keep Windows process bootstrap usable after env_clear() without
        // inheriting PATH, user profile data, proxy settings, or credentials.
        // Operators may still explicitly map SYSTEMROOT to another source.
        if let Some(system_root) = std::env::var_os("SYSTEMROOT") {
            resolved.push(("SYSTEMROOT".to_string(), system_root));
        }
    }
    for (destination, source) in &config.env_from_env {
        // Keep the Runner transport/account secret invariant authoritative even
        // if a caller constructs config without going through load_config.
        if is_sensitive_env_key(destination)
            || is_sensitive_env_key(source)
            || super::shell::is_desktop_mcp_env_key(destination)
        {
            return Err(ProviderFailure::before_send("provider_env_forbidden"));
        }
        let Some(value) = std::env::var_os(source) else {
            return Err(ProviderFailure::before_send("provider_env_missing"));
        };
        resolved.push((destination.clone(), value));
    }
    Ok(resolved)
}

fn resolve_provider_cwd(
    config: &McpGatewayProviderConfig,
) -> Result<Option<&std::path::Path>, ProviderFailure> {
    let Some(cwd) = config.cwd.as_deref() else {
        return Ok(None);
    };
    let path = std::path::Path::new(cwd);
    if cwd.is_empty()
        || cwd.len() > MCP_GATEWAY_MAX_CWD_BYTES
        || cwd.contains('\0')
        || !path.is_absolute()
    {
        return Err(ProviderFailure::before_send("provider_cwd_invalid"));
    }
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(path)),
        _ => Err(ProviderFailure::before_send("provider_cwd_unavailable")),
    }
}

fn validate_provider_tool_result_structure(result: &Value) -> Result<(), ProviderFailure> {
    // Preserve the existing JSON depth/node/string and 512 KiB non-image
    // defenses while exempting only the separately bounded image.data and
    // embedded resource.blob payloads from the generic JSON-string ceiling.
    let mut structural = result.clone();
    if let Some(items) = structural.get_mut("content").and_then(Value::as_array_mut) {
        for item in items {
            match item.get("type").and_then(Value::as_str) {
                Some("image") => {
                    if let Some(data) = item
                        .as_object_mut()
                        .and_then(|object| object.get_mut("data"))
                    {
                        if data.is_string() {
                            *data = Value::String(String::new());
                        }
                    }
                }
                Some("resource") => {
                    if let Some(blob) = item
                        .get_mut("resource")
                        .and_then(Value::as_object_mut)
                        .and_then(|resource| resource.get_mut("blob"))
                    {
                        if blob.is_string() {
                            *blob = Value::String(String::new());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    validate_json_value(
        &structural,
        MCP_GATEWAY_MAX_RESULT_BYTES,
        "provider tool result",
    )
    .map_err(|_| ProviderFailure::completed("invalid_provider_result"))
}

impl ProviderTransport {
    fn new(
        outgoing: tokio::sync::mpsc::Sender<TxJsonRpcMessage<RoleClient>>,
        incoming: tokio::sync::mpsc::Receiver<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
        reader_fault: Arc<Mutex<TerminalObservation>>,
    ) -> Self {
        Self {
            outgoing,
            incoming,
            reader_fault,
        }
    }
}

impl Transport<RoleClient> for ProviderTransport {
    type Error = std::io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        let outgoing = self.outgoing.clone();
        let fault = Arc::clone(&self.reader_fault);
        async move {
            outgoing.send(item).await.map_err(|_| {
                remember_terminal_fault(&fault, ReaderFault::Stdin);
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "MCP provider stdio transport is closed",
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

impl Drop for ProviderTransport {
    fn drop(&mut self) {
        remember_service_end(&self.reader_fault);
    }
}

impl ProviderConnection {
    fn connect(
        config: &McpGatewayProviderConfig,
        timeout: Duration,
        diagnostics: Arc<Mutex<ProviderObservation>>,
    ) -> Result<Self, ProviderFailure> {
        match config.transport {
            McpGatewayTransportKind::Stdio => Self::spawn(config, timeout, diagnostics),
            McpGatewayTransportKind::StreamableHttp => {
                Self::connect_streamable_http(config, timeout, diagnostics)
            }
        }
    }

    fn connect_streamable_http(
        config: &McpGatewayProviderConfig,
        timeout: Duration,
        diagnostics: Arc<Mutex<ProviderObservation>>,
    ) -> Result<Self, ProviderFailure> {
        let started = Instant::now();
        let url = config
            .url
            .as_deref()
            .ok_or_else(|| ProviderFailure::before_send("provider_endpoint_blocked"))?;
        let secret_headers =
            resolve_streamable_http_headers(config).map_err(ProviderFailure::before_send)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|_| {
                setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Spawn,
                    "provider_runtime_unavailable",
                )
            })?;
        // Effective Runner egress policy (DenyAll by operator default). When
        // invoked outside a dispatch scope (direct unit usage), preserve the
        // legacy SSRF-only baseline with an explicit Unrestricted policy.
        let egress_policy = crate::webcodex_runner::config::active_spawn_policy()
            .map(|policy| policy.egress_policy())
            .unwrap_or_else(|| webcodex_core::egress_policy::EgressPolicy {
                mode: webcodex_core::egress_policy::EgressMode::Unrestricted,
                ..webcodex_core::egress_policy::EgressPolicy::default()
            });
        let (endpoint, extra_root_cert_der) = match runtime.block_on(
            resolve_and_pin_endpoint_with_policy(url, timeout, &egress_policy),
        ) {
            Ok(resolved) => resolved,
            Err(code) => {
                // Do not block in `Runtime::drop` waiting on a hung OS DNS
                // `getaddrinfo` worker after `DNS_RESOLUTION_TIMEOUT_CAP`.
                runtime.shutdown_background();
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Spawn,
                    code,
                ));
            }
        };
        let remaining = match timeout
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
        {
            Some(remaining) => remaining,
            None => {
                runtime.shutdown_background();
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Spawn,
                    "provider_timeout",
                ));
            }
        };
        let client =
            match build_pinned_http_client(&endpoint, remaining, extra_root_cert_der.as_deref()) {
                Ok(client) => client,
                Err(code) => {
                    runtime.shutdown_background();
                    return Err(setup_failure(
                        &diagnostics,
                        ProviderFailureStage::Spawn,
                        code,
                    ));
                }
            };
        let reader_fault = Arc::new(Mutex::new(TerminalObservation {
            stage: ProviderFailureStage::Initialize,
            first: None,
            service_started: false,
            service_ended: false,
            retiring: false,
        }));
        diagnostics
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .reader_fault = Some(Arc::clone(&reader_fault));

        let (transport, handle) = start_streamable_http_transport(
            &runtime,
            client,
            endpoint.url,
            secret_headers,
            Arc::clone(&reader_fault),
        );
        let client_config = ClientConfig::new(
            ClientCapabilities::default(),
            Implementation::new("webcodex-runner-mcp-gateway", env!("CARGO_PKG_VERSION")),
        )
        .with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE);

        update_provider_diagnostics(&diagnostics, |snapshot| {
            snapshot.phase = McpGatewayProviderPhase::Initializing;
            snapshot.process_alive = false;
            snapshot.transport_connected = true;
        });

        let setup = (|| {
            if let Some(code) = terminal_fault(&reader_fault) {
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    code,
                ));
            }
            let remaining = timeout
                .checked_sub(started.elapsed())
                .filter(|remaining| !remaining.is_zero())
                .ok_or_else(|| {
                    setup_failure(
                        &diagnostics,
                        ProviderFailureStage::Initialize,
                        "provider_timeout",
                    )
                })?;
            let initialized = runtime.block_on(async {
                tokio::time::timeout(remaining, client_config.serve(transport)).await
            });
            let client = match initialized {
                Ok(Ok(client)) => {
                    mark_http_service_started(&reader_fault);
                    client
                }
                Ok(Err(_)) => {
                    return Err(setup_failure(
                        &diagnostics,
                        ProviderFailureStage::Initialize,
                        "provider_initialize_invalid",
                    ));
                }
                Err(_) => {
                    return Err(setup_failure(
                        &diagnostics,
                        ProviderFailureStage::Initialize,
                        "provider_timeout",
                    ));
                }
            };
            let peer_info = client.peer().peer_info().ok_or_else(|| {
                setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    "provider_initialize_invalid",
                )
            })?;
            let negotiated_version = peer_info.protocol_version.clone();
            if !ProtocolVersion::KNOWN_VERSIONS.contains(&negotiated_version)
                || !negotiated_version.has_initialize()
            {
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    "provider_protocol_version_unsupported",
                ));
            }
            if peer_info.capabilities.tools.is_none()
                || peer_info.server_info.as_ref().is_none_or(|info| {
                    info.name.trim().is_empty()
                        || info.version.trim().is_empty()
                        || info.name.len() > 128
                        || info.version.len() > 128
                        || info.name.chars().any(char::is_control)
                        || info.version.chars().any(char::is_control)
                })
            {
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    "provider_initialize_invalid",
                ));
            }
            runtime.block_on(
                client
                    .peer()
                    .set_response_cache_config(ClientCacheConfig::disabled()),
            );
            let negotiated_protocol_version = negotiated_version.to_string();
            update_provider_diagnostics(&diagnostics, |snapshot| {
                snapshot.phase = McpGatewayProviderPhase::Initialized;
                snapshot.process_alive = false;
                snapshot.transport_connected = true;
                snapshot.protocol_initialized = true;
                snapshot.tools_discovered = false;
                snapshot.negotiated_protocol_version = Some(negotiated_protocol_version);
                snapshot.failure_stage = None;
                snapshot.error_code = None;
            });
            if let Some(code) = terminal_fault(&reader_fault) {
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    code,
                ));
            }
            Ok(client)
        })();
        match setup {
            Ok(client) => Ok(Self {
                client: Some(client),
                runtime: Some(runtime),
                backend: ProviderBackend::StreamableHttp(handle),
                reader_fault,
                diagnostics,
                terminated: false,
            }),
            Err(error) => {
                handle.close_best_effort_and_shutdown(Some(runtime));
                Err(error)
            }
        }
    }

    fn spawn(
        config: &McpGatewayProviderConfig,
        timeout: Duration,
        diagnostics: Arc<Mutex<ProviderObservation>>,
    ) -> Result<Self, ProviderFailure> {
        Self::spawn_with_worker_start(
            config,
            timeout,
            diagnostics,
            |name, work| {
                std::thread::Builder::new()
                    .name(name)
                    .spawn(work)
                    .map(|_| ())
            },
            #[cfg(test)]
            None,
        )
    }

    // The private starter is also the deterministic failure-injection seam.
    fn spawn_with_worker_start(
        config: &McpGatewayProviderConfig,
        timeout: Duration,
        diagnostics: Arc<Mutex<ProviderObservation>>,
        mut start_worker: impl FnMut(String, Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
        #[cfg(test)] setup_fault: Option<SetupFault>,
    ) -> Result<Self, ProviderFailure> {
        // Resolve the complete operator-declared execution context before
        // creating the child. Missing env sources or unavailable cwd therefore
        // cannot produce a partially initialized provider process.
        let environment = resolve_provider_environment(config)?;
        let cwd = resolve_provider_cwd(config)?;
        let mut command = Command::new(&config.executable);
        command
            .args(&config.args)
            // Never inherit the Runner process environment implicitly. The
            // resolved environment below is limited to explicit env_from_env
            // mappings plus the minimal non-secret Windows OS bootstrap.
            .env_clear();
        webcodex_process::mark_command_environment_isolated(&mut command);
        for (destination, value) in environment {
            command.env(destination, value);
        }
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child =
            crate::webcodex_runner::config::spawn_background_with_default_policy(&mut command)
                .map_err(|_| ProviderFailure::before_send("provider_spawn_failed"))?;
        update_provider_diagnostics(&diagnostics, |snapshot| {
            snapshot.phase = McpGatewayProviderPhase::Spawned;
            snapshot.process_alive = true;
            snapshot.transport_connected = false;
            snapshot.protocol_initialized = false;
            snapshot.tools_discovered = false;
        });

        let setup = (|| {
            // Test-only injection at the actual Option/Result boundaries.
            // Production never selects a fault or changes the setup path.
            #[cfg(test)]
            match setup_fault {
                Some(SetupFault::MissingStdin) => drop(child.child_mut().stdin.take()),
                Some(SetupFault::MissingStdout) => drop(child.child_mut().stdout.take()),
                Some(SetupFault::MissingStderr) => drop(child.child_mut().stderr.take()),
                _ => {}
            }
            let stdio_failure = || {
                setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Spawn,
                    "provider_stdio_unavailable",
                )
            };
            let stdin = child.child_mut().stdin.take().ok_or_else(stdio_failure)?;
            let stdout = child.child_mut().stdout.take().ok_or_else(stdio_failure)?;
            let stderr = child.child_mut().stderr.take().ok_or_else(stdio_failure)?;

            // Both directions use bounded Tokio channels. Blocking OS pipe I/O is
            // confined to dedicated threads; RMCP owns JSON-RPC correlation,
            // notifications, server requests, cancellation, and protocol lifecycle.
            let (incoming_sender, incoming_receiver) = tokio::sync::mpsc::channel(8);
            let (outgoing_sender, outgoing_receiver) = tokio::sync::mpsc::channel(8);
            let reader_fault = Arc::new(Mutex::new(TerminalObservation {
                stage: ProviderFailureStage::Spawn,
                first: None,
                service_started: false,
                service_ended: false,
                retiring: false,
            }));
            diagnostics
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .reader_fault = Some(Arc::clone(&reader_fault));

            // One connection, one initialize request. Publish its exact ID before
            // writing to stdin so only its response is subject to the version guard.
            let initialize_request_id = Arc::new(Mutex::new(None::<RequestId>));
            let stdout_initialize_id = Arc::clone(&initialize_request_id);
            let stdout_sender = incoming_sender.clone();
            let stdout_fault = Arc::clone(&reader_fault);
            start_setup_worker(
                &diagnostics,
                &mut start_worker,
                format!("wc-mcp-{}", config.id),
                "provider_reader_unavailable",
                move || {
                    provider_stdout_reader(
                        stdout,
                        stdout_sender,
                        stdout_fault,
                        stdout_initialize_id,
                    )
                },
            )?;

            let writer_sender = incoming_sender.clone();
            let writer_fault = Arc::clone(&reader_fault);
            start_setup_worker(
                &diagnostics,
                &mut start_worker,
                format!("wc-mcp-stdin-{}", config.id),
                "provider_writer_unavailable",
                move || {
                    provider_stdin_writer(
                        stdin,
                        outgoing_receiver,
                        writer_sender,
                        writer_fault,
                        initialize_request_id,
                    )
                },
            )?;

            let stderr_provider_id = config.id.clone();
            start_setup_worker(
                &diagnostics,
                &mut start_worker,
                format!("wc-mcp-stderr-{}", config.id),
                "provider_reader_unavailable",
                move || provider_stderr_reader(stderr, &stderr_provider_id),
            )?;

            let build_runtime = || {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build()
            };
            #[cfg(test)]
            let build_runtime = || {
                if setup_fault == Some(SetupFault::RuntimeBuild) {
                    Err(std::io::Error::other("synthetic runtime build failure"))
                } else {
                    build_runtime()
                }
            };
            let runtime = build_runtime().map_err(|_| {
                setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Spawn,
                    "provider_runtime_unavailable",
                )
            })?;

            // Keep stdin alive until the handshake result is classified. SDK
            // cancellation must not close stdin and manufacture the first EOF.
            let handshake_stdin = outgoing_sender.clone();
            let transport = ProviderTransport::new(
                outgoing_sender,
                incoming_receiver,
                Arc::clone(&reader_fault),
            );
            let client_config = ClientConfig::new(
                ClientCapabilities::default(),
                Implementation::new("webcodex-runner-mcp-gateway", env!("CARGO_PKG_VERSION")),
            )
            .with_protocol_version(ProtocolVersion::LATEST_WITH_INITIALIZE);

            update_provider_diagnostics(&diagnostics, |snapshot| {
                snapshot.phase = McpGatewayProviderPhase::Initializing;
                snapshot.process_alive = true;
                snapshot.transport_connected = true;
            });

            // A terminal event published before this transition owns the
            // first failure. Do not begin negotiation on that failed transport.
            if let Some(code) = terminal_fault(&reader_fault) {
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    code,
                ));
            }
            let initialized = runtime.block_on(async {
                tokio::time::timeout(timeout, client_config.serve(transport)).await
            });
            let client = match initialized {
                Ok(Ok(client)) => {
                    mark_service_started(&reader_fault);
                    client
                }
                Ok(Err(_)) => {
                    return Err(setup_failure(
                        &diagnostics,
                        ProviderFailureStage::Initialize,
                        "provider_initialize_invalid",
                    ));
                }
                Err(_) => {
                    return Err(setup_failure(
                        &diagnostics,
                        ProviderFailureStage::Initialize,
                        "provider_timeout",
                    ));
                }
            };

            let peer_info = client.peer().peer_info();
            #[cfg(test)]
            let peer_info = if setup_fault == Some(SetupFault::MissingPeerInfo) {
                None
            } else {
                peer_info
            };
            let peer_info = peer_info.ok_or_else(|| {
                setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    "provider_initialize_invalid",
                )
            })?;
            let negotiated_version = peer_info.protocol_version.clone();
            if !ProtocolVersion::KNOWN_VERSIONS.contains(&negotiated_version)
                || !negotiated_version.has_initialize()
            {
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    "provider_protocol_version_unsupported",
                ));
            }
            if peer_info.capabilities.tools.is_none()
                || peer_info.server_info.as_ref().is_none_or(|info| {
                    info.name.trim().is_empty()
                        || info.version.trim().is_empty()
                        || info.name.len() > 128
                        || info.version.len() > 128
                        || info.name.chars().any(char::is_control)
                        || info.version.chars().any(char::is_control)
                })
            {
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    "provider_initialize_invalid",
                ));
            }
            // Tool schemas are preflighted for every call. Disable RMCP's optional
            // response cache so a provider-supplied TTL cannot hide schema changes.
            runtime.block_on(
                client
                    .peer()
                    .set_response_cache_config(ClientCacheConfig::disabled()),
            );
            let negotiated_protocol_version = negotiated_version.to_string();
            update_provider_diagnostics(&diagnostics, |snapshot| {
                snapshot.phase = McpGatewayProviderPhase::Initialized;
                snapshot.process_alive = true;
                snapshot.transport_connected = true;
                snapshot.protocol_initialized = true;
                snapshot.tools_discovered = false;
                snapshot.negotiated_protocol_version = Some(negotiated_protocol_version);
                snapshot.failure_stage = None;
                snapshot.error_code = None;
            });

            if let Some(code) = terminal_fault(&reader_fault) {
                return Err(setup_failure(
                    &diagnostics,
                    ProviderFailureStage::Initialize,
                    code,
                ));
            }
            drop(handshake_stdin);
            Ok((client, runtime, reader_fault))
        })();
        match setup {
            Ok((client, runtime, reader_fault)) => Ok(Self {
                client: Some(client),
                runtime: Some(runtime),
                backend: ProviderBackend::Stdio(child),
                reader_fault,
                diagnostics,
                terminated: false,
            }),
            Err(error) => {
                // Every setup error has already sealed its cause before any
                // local cleanup. Confirm direct-child exit if possible.
                let exited = terminate_owned_provider_child(&mut child);
                if exited {
                    update_provider_diagnostics(&diagnostics, |snapshot| {
                        snapshot.process_alive = false
                    });
                }
                Err(error)
            }
        }
    }

    fn tools_list(
        &mut self,
        timeout: Duration,
        max_description_bytes: usize,
    ) -> Result<Vec<McpGatewayTool>, ProviderFailure> {
        update_provider_diagnostics(&self.diagnostics, |snapshot| {
            snapshot.phase = McpGatewayProviderPhase::Listing;
            snapshot.tools_discovered = false;
        });
        if let Some(code) = terminal_fault(&self.reader_fault) {
            return Err(ProviderFailure::before_send(code));
        }
        let result = self.list_inner(timeout, max_description_bytes);
        match &result {
            Ok(_) => update_provider_diagnostics(&self.diagnostics, |snapshot| {
                snapshot.phase = McpGatewayProviderPhase::Ready;
                snapshot.tools_discovered = true;
                snapshot.failure_stage = None;
                snapshot.error_code = None;
            }),
            Err(error) => {
                self.record_failure(ProviderFailureStage::ToolsList, error.code, error.fatal)
            }
        }
        result
    }

    fn list_inner(
        &self,
        timeout: Duration,
        max_description_bytes: usize,
    ) -> Result<Vec<McpGatewayTool>, ProviderFailure> {
        let client = self
            .client
            .as_ref()
            .ok_or_else(|| ProviderFailure::before_send("provider_unavailable"))?;
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| ProviderFailure::before_send("provider_unavailable"))?;
        let response = runtime.block_on(async {
            tokio::time::timeout(
                timeout,
                client
                    .peer()
                    .list_all_tools_with_max_pages(MCP_GATEWAY_MAX_TOOLS_LIST_PAGES),
            )
            .await
        });
        let listed = match response {
            Err(_) => {
                return Err(ProviderFailure::after_send("provider_timeout"));
            }
            Ok(Err(error)) => {
                return Err(self.service_failure(error, "invalid_provider_tools"));
            }
            Ok(Ok(listed)) => listed,
        };
        let result = serde_json::to_value(&listed.items)
            .map(|tools| json!({ "tools": tools }))
            .map_err(|_| ProviderFailure::completed("invalid_provider_tools"))?;
        parse_provider_tools(result, max_description_bytes)
    }

    fn tools_call(
        &mut self,
        name: &str,
        arguments: Value,
        timeout: Duration,
        allow_resource_links: bool,
        allow_embedded_resources: bool,
    ) -> Result<McpGatewayToolResult, ProviderFailure> {
        // Caller metadata deliberately stops at the WebCodex trust boundary.
        // call_tool sends exactly one request; no automatic tool replay is allowed.
        let arguments = arguments
            .as_object()
            .cloned()
            .ok_or_else(|| ProviderFailure::not_started("invalid_bridge_request"))?;
        let params = CallToolRequestParams::new(name.to_string()).with_arguments(arguments);
        update_provider_diagnostics(&self.diagnostics, |snapshot| {
            snapshot.phase = McpGatewayProviderPhase::Calling;
        });
        if let Some(code) = terminal_fault(&self.reader_fault) {
            return Err(ProviderFailure::before_send(code));
        }
        let result = self.call_inner(
            params,
            timeout,
            allow_resource_links,
            allow_embedded_resources,
        );
        match &result {
            Ok(result) if !result.is_error => {
                update_provider_diagnostics(&self.diagnostics, |snapshot| {
                    snapshot.phase = McpGatewayProviderPhase::Ready;
                    snapshot.last_successful_call_unix_ms = Some(current_unix_ms());
                    snapshot.last_successful_call_generation = snapshot.connection_generation;
                    snapshot.failure_stage = None;
                    snapshot.error_code = None;
                })
            }
            Ok(_) => self.record_failure(
                ProviderFailureStage::ToolsCall,
                "provider_business_error",
                false,
            ),
            Err(error) => {
                self.record_failure(ProviderFailureStage::ToolsCall, error.code, error.fatal)
            }
        }
        result
    }

    fn call_inner(
        &self,
        params: CallToolRequestParams,
        timeout: Duration,
        allow_resource_links: bool,
        allow_embedded_resources: bool,
    ) -> Result<McpGatewayToolResult, ProviderFailure> {
        let client = self
            .client
            .as_ref()
            .ok_or_else(|| ProviderFailure::before_send("provider_unavailable"))?;
        let runtime = self
            .runtime
            .as_ref()
            .ok_or_else(|| ProviderFailure::before_send("provider_unavailable"))?;
        let response = runtime.block_on(async {
            tokio::time::timeout(timeout, client.peer().call_tool(params)).await
        });
        let provider_result = match response {
            Err(_) => {
                return Err(ProviderFailure::after_send("provider_timeout"));
            }
            Ok(Err(error)) => {
                return Err(self.service_failure(error, "invalid_provider_result"));
            }
            Ok(Ok(result)) => result,
        };

        let raw_result = serde_json::to_value(&provider_result)
            .map_err(|_| ProviderFailure::completed("invalid_provider_result"))?;
        validate_provider_tool_result_structure(&raw_result)?;
        let mut content = Vec::with_capacity(provider_result.content.len());
        for block in provider_result.content {
            match &block {
                ContentBlock::Resource(_) if !allow_embedded_resources => {
                    return Err(ProviderFailure::completed("unsupported_provider_content"));
                }
                ContentBlock::ResourceLink(_) if !allow_resource_links => {
                    return Err(ProviderFailure::completed("unsupported_provider_content"));
                }
                ContentBlock::Audio(_) => {
                    return Err(ProviderFailure::completed("unsupported_provider_content"));
                }
                _ => {}
            }
            let value = serde_json::to_value(block)
                .map_err(|_| ProviderFailure::completed("invalid_provider_result"))?;
            let item = serde_json::from_value::<McpGatewayContent>(value)
                .map_err(|_| ProviderFailure::completed("invalid_provider_result"))?;
            content.push(item);
        }
        let result = McpGatewayToolResult {
            content,
            structured_content: provider_result.structured_content,
            is_error: provider_result.is_error.unwrap_or(false),
        };
        if validate_tool_result(&result).is_err() {
            return Err(ProviderFailure::completed("invalid_provider_result"));
        }
        Ok(result)
    }

    fn service_failure(
        &self,
        error: ServiceError,
        unexpected_code: &'static str,
    ) -> ProviderFailure {
        let failure = if let Some(code) = terminal_fault(&self.reader_fault) {
            ProviderFailure::after_send(code)
        } else {
            match error {
                ServiceError::McpError(_) => ProviderFailure::rpc_error(),
                ServiceError::TransportSend(_) => {
                    ProviderFailure::after_send("provider_stdin_failed")
                }
                ServiceError::TransportClosed => ProviderFailure::after_send("provider_eof"),
                ServiceError::Timeout { .. } => ProviderFailure::after_send("provider_timeout"),
                ServiceError::ListPaginationExceeded { .. } => {
                    ProviderFailure::completed("provider_pagination_limit")
                }
                ServiceError::UnexpectedResponse => ProviderFailure::completed(unexpected_code),
                ServiceError::Cancelled { .. } => ProviderFailure::after_send("provider_cancelled"),
                _ => ProviderFailure::after_send("provider_protocol_error"),
            }
        };
        failure
    }

    // Both passive status and explicit recovery use the same process facts.
    // Never turn an observation error into evidence of EOF or confirmed exit.
    fn observe_child(&mut self) -> Option<&'static str> {
        match &mut self.backend {
            ProviderBackend::Stdio(child) => {
                let observation = child.try_wait().map(|status| status.is_some());
                observe_provider_child(&self.diagnostics, observation)
            }
            ProviderBackend::StreamableHttp(_) => terminal_fault(&self.reader_fault),
        }
    }

    fn record_failure(&self, stage: ProviderFailureStage, code: &'static str, fatal: bool) {
        record_provider_failure(&self.diagnostics, stage, code, fatal);
    }
    fn terminate(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        // Local retirement is not a newly observed remote transport failure.
        // Preserve an already published terminal event; ignore later signals
        // caused by killing/dropping the connection ourselves.
        self.reader_fault
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retiring = true;
        self.client.take();
        let runtime = self.runtime.take();
        match &mut self.backend {
            ProviderBackend::Stdio(child) => {
                // ManagedChild remains the sole process-tree owner. Termination and
                // reaping share one bounded deadline; the RMCP service/runtime are
                // shut down safely without panicking inside an outer Tokio runtime.
                let exited = terminate_owned_provider_child(child);
                shutdown_owned_runtime(runtime);
                update_provider_diagnostics(&self.diagnostics, |snapshot| {
                    retire_provider_snapshot(snapshot, exited);
                });
            }
            ProviderBackend::StreamableHttp(handle) => {
                handle.close_best_effort_and_shutdown(runtime);
                update_provider_diagnostics(&self.diagnostics, |snapshot| {
                    retire_provider_snapshot(snapshot, true);
                });
            }
        }
    }
}

fn shutdown_owned_runtime(runtime: Option<tokio::runtime::Runtime>) {
    let Some(runtime) = runtime else {
        return;
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        runtime.shutdown_background();
    } else {
        runtime.shutdown_timeout(Duration::from_secs(1));
    }
}

// Observe direct child exit and connection failure atomically, so Busy status
// cannot see P=false with a still-connected transport.
fn observe_provider_child(
    diagnostics: &Arc<Mutex<ProviderObservation>>,
    result: std::io::Result<bool>,
) -> Option<&'static str> {
    match result {
        Ok(false) => {
            update_provider_diagnostics(diagnostics, |d| d.process_alive = true);
            None
        }
        Ok(true) => Some(record_failure_observation(
            diagnostics,
            ProviderFailureStage::Idle,
            "provider_eof",
            true,
            false,
            Some(false),
        )),
        Err(_) => Some(record_failure_observation(
            diagnostics,
            ProviderFailureStage::Idle,
            "provider_unavailable",
            true,
            false,
            None,
        )),
    }
}

// Setup and full-connection retirement share the same bounded owned-child cleanup.
fn terminate_owned_provider_child(child: &mut ManagedChild) -> bool {
    let deadline = Instant::now() + Duration::from_secs(1);
    let _ = child.terminate_tree();
    let _ = child.wait_tree_exit(deadline.saturating_duration_since(Instant::now()));
    wait_for_provider_exit(deadline, || child.try_wait().map(|status| status.is_some()))
}

// Only successful direct-child exit observation establishes P=false.
// A failed tree wait, timeout or try_wait error is not evidence of exit.
fn wait_for_provider_exit(
    deadline: Instant,
    mut try_exited: impl FnMut() -> std::io::Result<bool>,
) -> bool {
    loop {
        match try_exited() {
            Ok(true) => return true,
            Err(_) => return false,
            Ok(false) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10).min(remaining));
            }
        }
    }
}

fn retire_provider_snapshot(snapshot: &mut McpGatewayProviderDiagnostics, exited: bool) {
    snapshot.phase = McpGatewayProviderPhase::Retired;
    if exited {
        snapshot.process_alive = false;
    }
    snapshot.transport_connected = false;
    snapshot.protocol_initialized = false;
    snapshot.tools_discovered = false;
}

impl Drop for ProviderConnection {
    fn drop(&mut self) {
        self.terminate();
    }
}

fn parse_provider_tools(
    result: Value,
    max_description_bytes: usize,
) -> Result<Vec<McpGatewayTool>, ProviderFailure> {
    let encoded = serde_json::to_vec(&result)
        .map_err(|_| ProviderFailure::completed("invalid_provider_tools"))?;
    if encoded.len() > MCP_GATEWAY_MAX_MESSAGE_BYTES {
        return Err(ProviderFailure::completed("invalid_provider_tools"));
    }
    let object = result
        .as_object()
        .ok_or_else(|| ProviderFailure::completed("invalid_provider_tools"))?;
    let raw_tools = object
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| ProviderFailure::completed("invalid_provider_tools"))?;
    if raw_tools.len() > MCP_GATEWAY_MAX_TOOL_COUNT {
        return Err(ProviderFailure::completed("invalid_provider_tools"));
    }
    // The catalog has an aggregate byte/count bound; each tool gets its own
    // JSON node budget. Validate other response fields independently too.
    let mut envelope = object.clone();
    envelope.insert("tools".to_string(), json!([]));
    validate_json_value(
        &Value::Object(envelope),
        MCP_GATEWAY_MAX_MESSAGE_BYTES,
        "provider tools response",
    )
    .map_err(|_| ProviderFailure::completed("invalid_provider_tools"))?;
    let mut tools = Vec::with_capacity(raw_tools.len());
    for raw in raw_tools {
        validate_json_value(
            &json!({"tools": [raw]}),
            MCP_GATEWAY_MAX_MESSAGE_BYTES,
            "provider tool",
        )
        .map_err(|_| ProviderFailure::completed("invalid_provider_tools"))?;
        let object = raw
            .as_object()
            .ok_or_else(|| ProviderFailure::completed("invalid_provider_tools"))?;
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| ProviderFailure::completed("invalid_provider_tools"))?;
        let title = object
            .get("title")
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| ProviderFailure::completed("invalid_provider_tools"))
            })
            .transpose()?;
        let description = object
            .get("description")
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| ProviderFailure::completed("invalid_provider_tools"))
            })
            .transpose()?;
        let input_schema = object
            .get("inputSchema")
            .cloned()
            .ok_or_else(|| ProviderFailure::completed("invalid_provider_tools"))?;
        let output_schema = object.get("outputSchema").cloned();
        let annotations = object.get("annotations").cloned();
        let meta = object.get("_meta").cloned();
        tools.push(McpGatewayTool {
            name: name.to_string(),
            title,
            description,
            input_schema,
            output_schema,
            annotations,
            meta,
        });
    }
    validate_tools_with_description_limit(&tools, max_description_bytes)
        .map_err(|error| ProviderFailure::completed("invalid_provider_tools").with_detail(error))?;
    Ok(tools)
}

fn reader_fault_code(fault: ReaderFault) -> &'static str {
    match fault {
        ReaderFault::Malformed => "provider_malformed_json",
        ReaderFault::TooLarge => "provider_message_too_large",
        ReaderFault::Io => "provider_stdout_failed",
        ReaderFault::Eof => "provider_eof",
        ReaderFault::Stdin => "provider_stdin_failed",
        ReaderFault::NotificationFlood => "provider_notification_flood",
        ReaderFault::UnsupportedProtocolVersion => "provider_protocol_version_unsupported",
        ReaderFault::TlsFailed => "provider_tls_failed",
        ReaderFault::RedirectBlocked => "provider_redirect_blocked",
        ReaderFault::HttpAuthFailed => "provider_http_auth_failed",
        ReaderFault::HttpError => "provider_http_error",
    }
}

pub(crate) fn remember_terminal_fault(fault: &Mutex<TerminalObservation>, reason: ReaderFault) {
    let mut slot = fault.lock().unwrap_or_else(|p| p.into_inner());
    if !slot.retiring && slot.first.is_none() {
        slot.first = Some((slot.stage, reader_fault_code(reason)));
    }
}

// Local cancellation of an unfinished handshake is not a remote EOF.
// If serve succeeds, any earlier service termination is promoted instead.
pub(crate) fn remember_service_end(fault: &Mutex<TerminalObservation>) {
    let mut slot = fault.lock().unwrap_or_else(|p| p.into_inner());
    slot.service_ended = true;
    if !slot.retiring && slot.service_started && slot.first.is_none() {
        slot.first = Some((slot.stage, "provider_eof"));
    }
}

pub(crate) fn mark_service_started(fault: &Mutex<TerminalObservation>) {
    let mut slot = fault.lock().unwrap_or_else(|p| p.into_inner());
    slot.service_started = true;
    if !slot.retiring && slot.service_ended && slot.first.is_none() {
        slot.first = Some((slot.stage, "provider_eof"));
    }
}

fn terminal_fault(fault: &Mutex<TerminalObservation>) -> Option<&'static str> {
    fault
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .first
        .map(|(_, code)| code)
}

fn project_terminal(
    snapshot: &mut McpGatewayProviderDiagnostics,
    event: Option<(ProviderFailureStage, &'static str)>,
) {
    if let Some((stage, code)) = event {
        let retired = snapshot.phase == McpGatewayProviderPhase::Retired;
        apply_failure(snapshot, stage, code, true);
        if retired {
            snapshot.phase = McpGatewayProviderPhase::Retired;
        }
    }
}

fn apply_failure(
    snapshot: &mut McpGatewayProviderDiagnostics,
    stage: ProviderFailureStage,
    code: &'static str,
    fatal: bool,
) {
    if fatal {
        snapshot.phase = McpGatewayProviderPhase::Failed;
        snapshot.transport_connected = false;
        snapshot.protocol_initialized = false;
        snapshot.tools_discovered = false;
    } else {
        if matches!(stage, ProviderFailureStage::ToolsList) {
            snapshot.tools_discovered = false;
        }
        snapshot.phase = if snapshot.tools_discovered {
            McpGatewayProviderPhase::Ready
        } else {
            McpGatewayProviderPhase::Initialized
        };
    }
    snapshot.failure_stage = Some(stage.as_str().to_string());
    snapshot.error_code = Some(code.to_string());
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn update_provider_diagnostics(
    diagnostics: &Arc<Mutex<ProviderObservation>>,
    update: impl FnOnce(&mut McpGatewayProviderDiagnostics),
) {
    let mut observation = diagnostics.lock().unwrap_or_else(|p| p.into_inner());
    let fault = observation.reader_fault.clone();
    if let Some(fault) = fault {
        let mut slot = fault.lock().unwrap_or_else(|p| p.into_inner());
        update(&mut observation.snapshot);
        project_terminal(&mut observation.snapshot, slot.first);
        if slot.first.is_none() {
            slot.stage = ProviderFailureStage::during(observation.snapshot.phase);
        }
    } else {
        update(&mut observation.snapshot);
    }
}

fn record_provider_failure(
    diagnostics: &Arc<Mutex<ProviderObservation>>,
    stage: ProviderFailureStage,
    code: &'static str,
    fatal: bool,
) {
    record_failure_observation(diagnostics, stage, code, fatal, false, None);
}

// The first event, local cleanup fence, and optional confirmed process exit
// are published under the existing observation -> terminal slot lock order.
fn record_failure_observation(
    diagnostics: &Arc<Mutex<ProviderObservation>>,
    stage: ProviderFailureStage,
    code: &'static str,
    fatal: bool,
    local_cleanup: bool,
    process_alive: Option<bool>,
) -> &'static str {
    let mut observation = diagnostics.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(alive) = process_alive {
        observation.snapshot.process_alive = alive;
    }
    let fault = observation.reader_fault.clone();
    if let Some(fault) = fault {
        let mut slot = fault.lock().unwrap_or_else(|p| p.into_inner());
        if fatal && slot.first.is_none() {
            slot.first = Some((stage, code));
        }
        if local_cleanup {
            slot.retiring = true;
        }
        if let Some(first) = slot.first {
            project_terminal(&mut observation.snapshot, Some(first));
            return first.1;
        }
        apply_failure(&mut observation.snapshot, stage, code, fatal);
        slot.stage = ProviderFailureStage::during(observation.snapshot.phase);
    } else {
        apply_failure(&mut observation.snapshot, stage, code, fatal);
    }
    code
}

fn setup_failure(
    diagnostics: &Arc<Mutex<ProviderObservation>>,
    stage: ProviderFailureStage,
    code: &'static str,
) -> ProviderFailure {
    ProviderFailure::before_send(record_failure_observation(
        diagnostics,
        stage,
        code,
        true,
        true,
        None,
    ))
}

// A failed OS thread start drops its captured closure before returning Err.
// Keep ownership of the pipe/channel work until its failure is sealed.
fn start_setup_worker<F>(
    diagnostics: &Arc<Mutex<ProviderObservation>>,
    start: &mut impl FnMut(String, Box<dyn FnOnce() + Send>) -> std::io::Result<()>,
    name: String,
    error_code: &'static str,
    work: F,
) -> Result<(), ProviderFailure>
where
    F: FnOnce() + Send + 'static,
{
    let pending = Arc::new(Mutex::new(Some(work)));
    let worker = Arc::clone(&pending);
    let result = start(
        name,
        Box::new(move || {
            let work = worker.lock().unwrap_or_else(|p| p.into_inner()).take();
            if let Some(work) = work {
                work();
            }
        }),
    );
    let result =
        result.map_err(|_| setup_failure(diagnostics, ProviderFailureStage::Spawn, error_code));
    drop(pending);
    result
}
#[derive(Default)]
pub(crate) struct UnsolicitedWindow {
    start: Option<Instant>,
    count: usize,
}

impl UnsolicitedWindow {
    pub(crate) fn exceeded(&mut self, now: Instant) -> bool {
        if self
            .start
            .is_none_or(|start| now.duration_since(start) >= MCP_GATEWAY_UNSOLICITED_WINDOW)
        {
            self.start = Some(now);
            self.count = 0;
        }
        self.count += 1;
        self.count > MCP_GATEWAY_MAX_IGNORED_NOTIFICATIONS
    }

    pub(crate) fn reset(&mut self) {
        self.start = None;
        self.count = 0;
    }
}

fn provider_stdout_reader(
    stdout: ChildStdout,
    sender: tokio::sync::mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: Arc<Mutex<TerminalObservation>>,
    initialize_request_id: Arc<Mutex<Option<RequestId>>>,
) {
    let mut reader = BufReader::new(stdout);
    let mut unsolicited_window = UnsolicitedWindow::default();
    loop {
        let line = match read_bounded_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => {
                send_provider_reader_fault(&sender, &reader_fault, ReaderFault::Eof);
                return;
            }
            Err(fault) => {
                send_provider_reader_fault(&sender, &reader_fault, fault);
                return;
            }
        };
        let value = match serde_json::from_slice::<Value>(&line) {
            Ok(value) => value,
            Err(_) => {
                send_provider_reader_fault(&sender, &reader_fault, ReaderFault::Malformed);
                return;
            }
        };
        if is_provider_notification(&value) || provider_request_id(&value).is_some() {
            if unsolicited_window.exceeded(Instant::now()) {
                send_provider_reader_fault(&sender, &reader_fault, ReaderFault::NotificationFlood);
                return;
            }
        } else {
            unsolicited_window.reset();
        }
        // The SDK sends notifications/initialized during serve(). Guard the
        // actual initialize response before that happens; a result extension
        // named protocolVersion on tools/list or tools/call is not a handshake.
        if let Err(fault) = validate_initialize_response_version(&value, &initialize_request_id) {
            send_provider_reader_fault(&sender, &reader_fault, fault);
            return;
        }
        let message = match serde_json::from_value::<RxJsonRpcMessage<RoleClient>>(value) {
            Ok(message) => message,
            Err(_) => {
                send_provider_reader_fault(&sender, &reader_fault, ReaderFault::Malformed);
                return;
            }
        };
        if sender.blocking_send(Ok(message)).is_err() {
            // This is loss of our local receiver, not an observed pipe EOF.
            // An unfinished handshake may be cancelled locally.
            remember_service_end(&reader_fault);
            return;
        }
    }
}

pub(crate) fn validate_initialize_response_version(
    value: &Value,
    initialize_request_id: &Mutex<Option<RequestId>>,
) -> Result<(), ReaderFault> {
    // Only response envelopes can consume the pending handshake ID. Let rmcp
    // own JSON-RPC correlation and shape validation for all other messages.
    if value.get("method").is_some() || value.get("result").is_none() {
        return Ok(());
    }
    let Some(id) = value
        .get("id")
        .and_then(|id| serde_json::from_value::<RequestId>(id.clone()).ok())
    else {
        return Ok(());
    };
    let mut pending = initialize_request_id
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if pending.as_ref() != Some(&id) {
        return Ok(());
    }
    pending.take();
    drop(pending);
    if let Some(version) = value
        .pointer("/result/protocolVersion")
        .and_then(Value::as_str)
    {
        if !ProtocolVersion::KNOWN_VERSIONS
            .iter()
            .any(|known| known.as_str() == version && known.has_initialize())
        {
            return Err(ReaderFault::UnsupportedProtocolVersion);
        }
    }
    Ok(())
}

fn send_provider_reader_fault(
    sender: &tokio::sync::mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: &Mutex<TerminalObservation>,
    fault: ReaderFault,
) {
    // Publish before the bounded queue; health cannot depend on draining it.
    remember_terminal_fault(reader_fault, fault);
    let _ = sender.blocking_send(Err(fault));
}

fn provider_stdin_writer(
    mut stdin: ChildStdin,
    mut receiver: tokio::sync::mpsc::Receiver<TxJsonRpcMessage<RoleClient>>,
    fault_sender: tokio::sync::mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: Arc<Mutex<TerminalObservation>>,
    initialize_request_id: Arc<Mutex<Option<RequestId>>>,
) {
    while let Some(message) = receiver.blocking_recv() {
        let mut encoded = match serde_json::to_vec(&message) {
            Ok(encoded) => encoded,
            Err(_) => {
                send_provider_reader_fault(&fault_sender, &reader_fault, ReaderFault::Stdin);
                return;
            }
        };
        if encoded.len() > MCP_GATEWAY_MAX_MESSAGE_BYTES {
            send_provider_reader_fault(&fault_sender, &reader_fault, ReaderFault::TooLarge);
            return;
        }
        if let JsonRpcMessage::Request(request) = &message {
            if matches!(&request.request, ClientRequest::InitializeRequest(_)) {
                *initialize_request_id
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(request.id.clone());
            }
        }
        encoded.push(b'\n');
        if stdin.write_all(&encoded).is_err() {
            send_provider_reader_fault(&fault_sender, &reader_fault, ReaderFault::Stdin);
            return;
        }
    }
    remember_service_end(&reader_fault);
}
/// Drain stderr with fixed memory. Never decode or retain provider text.
/// Emit only numerical facts to the existing Runner log at stream closure.
fn provider_stderr_reader(stderr: ChildStderr, provider_id: &str) {
    let (bytes, newlines, read_failed) = drain_provider_stderr(stderr);
    tracing::debug!(
        provider_id,
        stderr_bytes = bytes,
        stderr_newlines = newlines,
        read_failed,
        "MCP provider stderr stream closed"
    );
}

fn drain_provider_stderr(mut stderr: impl Read) -> (u64, u64, bool) {
    let mut bytes = 0u64;
    let mut newlines = 0u64;
    let mut chunk = [0u8; 4096];
    loop {
        match stderr.read(&mut chunk) {
            Ok(0) => return (bytes, newlines, false),
            Ok(read) => {
                bytes = bytes.saturating_add(read as u64);
                newlines = newlines.saturating_add(
                    chunk[..read].iter().filter(|byte| **byte == b'\n').count() as u64,
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return (bytes, newlines, true),
        }
    }
}
pub(crate) fn provider_request_id(message: &Value) -> Option<Value> {
    let object = message.as_object()?;
    if object.get("jsonrpc")?.as_str()? != "2.0"
        || object.contains_key("result")
        || object.contains_key("error")
    {
        return None;
    }
    let method = object.get("method")?.as_str()?;
    if method.is_empty() || method.len() > 256 || method.chars().any(char::is_control) {
        return None;
    }
    if object
        .get("params")
        .is_some_and(|params| !params.is_object())
    {
        return None;
    }
    let id = object.get("id")?;
    match id {
        Value::String(value) if value.len() <= MCP_GATEWAY_MAX_PROVIDER_REQUEST_ID_BYTES => {
            Some(id.clone())
        }
        Value::Number(value) if value.is_i64() || value.is_u64() => Some(id.clone()),
        _ => None,
    }
}

fn read_bounded_line(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>, ReaderFault> {
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take((MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES + 2) as u64)
        .read_until(b'\n', &mut line)
        .map_err(|_| ReaderFault::Io)?;
    if read == 0 {
        return Ok(None);
    }
    if line.last() != Some(&b'\n') {
        return Err(if line.len() > MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES {
            ReaderFault::TooLarge
        } else {
            ReaderFault::Malformed
        });
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.is_empty() || line.len() > MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES {
        return Err(if line.len() > MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES {
            ReaderFault::TooLarge
        } else {
            ReaderFault::Malformed
        });
    }
    Ok(Some(line))
}

pub(crate) fn is_provider_notification(message: &Value) -> bool {
    let Some(object) = message.as_object() else {
        return false;
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || object.contains_key("id")
        || object.contains_key("result")
        || object.contains_key("error")
    {
        return false;
    }
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        return false;
    };
    if method.is_empty() || method.len() > 256 || method.chars().any(char::is_control) {
        return false;
    }
    match object.get("params") {
        None => true,
        Some(params) => params.is_object() || params.is_array(),
    }
}

fn provider_failure_response(error: ProviderFailure) -> McpGatewayResponse {
    let state = error.dispatch_state;
    let message = error.detail.unwrap_or_else(|| {
        match state {
            McpGatewayDispatchState::NotStarted => {
                "Provider request was not started; no downstream effect was dispatched"
            }
            McpGatewayDispatchState::OutcomeUnknown => {
                "Provider request may have been dispatched; outcome is unknown and must not be retried automatically"
            }
            McpGatewayDispatchState::Completed => {
                "Provider completed the request-response exchange but returned a downstream error or unsupported/invalid bounded result"
            }
        }
        .to_string()
    });
    McpGatewayResponse::error(state, error.code, message)
}

fn bridge_error(
    state: McpGatewayDispatchState,
    code: &'static str,
    message: &'static str,
) -> McpGatewayResponse {
    McpGatewayResponse::error(state, code, message)
}

fn stale_provider() -> McpGatewayResponse {
    bridge_error(
        McpGatewayDispatchState::NotStarted,
        "stale_provider",
        "Exact provider instance is unavailable; request was not routed elsewhere",
    )
}

#[cfg(test)]
#[path = "mcp_gateway_tests.rs"]
mod tests;
