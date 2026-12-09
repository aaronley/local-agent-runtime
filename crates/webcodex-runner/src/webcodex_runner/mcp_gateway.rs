//! Persistent Runner-owned stdio MCP providers for the built-in MCP gateway.
//!
//! Each configured provider has one process-lifetime logical identity. Its stdio
//! connection is initialized lazily and reused while healthy. A fatal protocol/
//! transport failure retires only that connection: the failed request is never
//! replayed, while a later explicit request may establish a fresh connection
//! under the same provider identity and revalidate tool schema before dispatch.

use super::config::{McpGatewayConfig, McpGatewayProviderConfig, MCP_GATEWAY_MAX_CWD_BYTES};
#[cfg(windows)]
use super::shell::env_keys_equal;
use super::shell::is_sensitive_env_key;
use rmcp::model::{
    CallToolRequestParams, ClientCapabilities, ClientConfig, ContentBlock, Implementation,
    ProtocolVersion,
};
use rmcp::service::{
    ClientCacheConfig, RoleClient, RunningService, RxJsonRpcMessage, ServiceError, TxJsonRpcMessage,
};
use rmcp::transport::Transport;
use rmcp::ServiceExt;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use webcodex_core::mcp_gateway::{
    validate_json_value, validate_request, validate_tool_result,
    validate_tools_with_description_limit, McpGatewayContent, McpGatewayDispatchState,
    McpGatewayProvider, McpGatewayProviderDiagnostics, McpGatewayProviderPhase,
    McpGatewayProviderState, McpGatewayRequest, McpGatewayResponse, McpGatewayResponsePayload,
    McpGatewayTool, McpGatewayToolResult, MCP_GATEWAY_MAX_MESSAGE_BYTES,
    MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES, MCP_GATEWAY_MAX_PROVIDER_STDERR_BYTES,
    MCP_GATEWAY_MAX_PROVIDER_STDERR_LINES, MCP_GATEWAY_MAX_RESULT_BYTES,
    MCP_GATEWAY_MAX_TOOL_COUNT,
};
use webcodex_process::ManagedChild;
const MCP_GATEWAY_MAX_IGNORED_NOTIFICATIONS: usize = 32;
const MCP_GATEWAY_MAX_TOOLS_LIST_PAGES: usize = 8;
// Limit bursts, not lifetime totals: an idle provider may ping indefinitely.
const MCP_GATEWAY_UNSOLICITED_WINDOW: Duration = Duration::from_secs(5);
const MCP_GATEWAY_MAX_PROVIDER_REQUEST_ID_BYTES: usize = 256;
const PROVIDER_NEVER_STARTED: u8 = 0;
const PROVIDER_HEALTHY: u8 = 1;
const PROVIDER_CONNECTION_RETIRED: u8 = 2;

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
    lifecycle: AtomicU8,
    accepting_requests: AtomicBool,
    session: Mutex<Option<ProviderConnection>>,
    diagnostics: Arc<Mutex<McpGatewayProviderDiagnostics>>,
}

struct ProviderConnection {
    // The RMCP service is dropped before its runtime and child. ManagedChild
    // remains the sole owner of process-tree termination and reaping.
    client: RunningService<RoleClient, ClientConfig>,
    runtime: tokio::runtime::Runtime,
    child: ManagedChild,
    reader_fault: Arc<Mutex<Option<ReaderFault>>>,
    diagnostics: Arc<Mutex<McpGatewayProviderDiagnostics>>,
    terminated: bool,
}

struct ProviderTransport {
    outgoing: tokio::sync::mpsc::Sender<TxJsonRpcMessage<RoleClient>>,
    incoming: tokio::sync::mpsc::Receiver<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    reader_fault: Arc<Mutex<Option<ReaderFault>>>,
}

#[derive(Debug, Clone)]
struct StderrRedactionContext {
    secrets: Vec<String>,
    paths: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
enum ReaderFault {
    Malformed,
    TooLarge,
    Io,
    Eof,
    Stdin,
    NotificationFlood,
    UnsupportedProtocolVersion,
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
            } => {
                let Some((provider, _, _)) =
                    self.exact_provider(&provider_id, &provider_instance_id)
                else {
                    return stale_provider();
                };
                McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
                    state: provider.lifecycle_state(),
                    diagnostics: include_diagnostics.then(|| provider.diagnostics_snapshot()),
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
        Self {
            config,
            instance_id: uuid::Uuid::new_v4().simple().to_string(),
            lifecycle: AtomicU8::new(PROVIDER_NEVER_STARTED),
            accepting_requests: AtomicBool::new(true),
            session: Mutex::new(None),
            diagnostics: Arc::new(Mutex::new(McpGatewayProviderDiagnostics::default())),
        }
    }

    fn retire_connection_nonblocking(&self) {
        self.accepting_requests.store(false, Ordering::SeqCst);
        self.lifecycle
            .store(PROVIDER_CONNECTION_RETIRED, Ordering::SeqCst);
        self.mark_retired();
        match self.session.try_lock() {
            Ok(mut session) => drop(session.take()),
            Err(TryLockError::WouldBlock) => {
                // An already-dispatched request owns the connection. Do not
                // interrupt it or block config reload; once that request drops
                // the last Arc<ProviderEntry>, the old connection is retired.
            }
            Err(TryLockError::Poisoned(poisoned)) => {
                let mut session = poisoned.into_inner();
                drop(session.take());
            }
        }
    }

    fn shutdown_connection(&self) {
        let mut session = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        drop(session.take());
        self.lifecycle
            .store(PROVIDER_CONNECTION_RETIRED, Ordering::SeqCst);
        self.mark_retired();
    }

    fn diagnostics_snapshot(&self) -> McpGatewayProviderDiagnostics {
        self.diagnostics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn update_diagnostics(&self, update: impl FnOnce(&mut McpGatewayProviderDiagnostics)) {
        let mut diagnostics = self
            .diagnostics
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        update(&mut diagnostics);
    }

    fn mark_retired(&self) {
        self.update_diagnostics(|diagnostics| {
            diagnostics.phase = McpGatewayProviderPhase::Retired;
            diagnostics.process_alive = false;
            diagnostics.transport_connected = false;
            diagnostics.protocol_initialized = false;
            diagnostics.tools_discovered = false;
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

    fn lifecycle_state(&self) -> McpGatewayProviderState {
        let mut session = match self.session.try_lock() {
            Ok(session) => session,
            Err(TryLockError::WouldBlock) => return McpGatewayProviderState::Busy,
            Err(TryLockError::Poisoned(_)) => return McpGatewayProviderState::ConnectionRetired,
        };
        if let Some(connection) = session.as_mut() {
            match connection.child.try_wait() {
                Ok(None) => {
                    self.lifecycle.store(PROVIDER_HEALTHY, Ordering::SeqCst);
                    return McpGatewayProviderState::Healthy;
                }
                Ok(Some(_)) | Err(_) => {
                    // Reap/drop the dead owned connection without starting a
                    // replacement. A later explicit interaction owns reconnect.
                    drop(session.take());
                    self.lifecycle
                        .store(PROVIDER_CONNECTION_RETIRED, Ordering::SeqCst);
                    self.mark_retired();
                    return McpGatewayProviderState::ConnectionRetired;
                }
            }
        }
        match self.lifecycle.load(Ordering::SeqCst) {
            PROVIDER_NEVER_STARTED => McpGatewayProviderState::NeverStarted,
            PROVIDER_HEALTHY | PROVIDER_CONNECTION_RETIRED => {
                McpGatewayProviderState::ConnectionRetired
            }
            _ => McpGatewayProviderState::ConnectionRetired,
        }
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
        let remaining = timeout
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| ProviderFailure::not_started("provider_busy"))?;
        if session.is_none() {
            self.update_diagnostics(|diagnostics| {
                let last_successful_call_unix_ms = diagnostics.last_successful_call_unix_ms;
                *diagnostics = McpGatewayProviderDiagnostics {
                    phase: McpGatewayProviderPhase::Spawning,
                    last_successful_call_unix_ms,
                    ..McpGatewayProviderDiagnostics::default()
                };
            });
            match ProviderConnection::spawn(&self.config, remaining, Arc::clone(&self.diagnostics))
            {
                Ok(connection) => {
                    self.lifecycle.store(PROVIDER_HEALTHY, Ordering::SeqCst);
                    *session = Some(connection);
                }
                Err(mut error) => {
                    self.update_diagnostics(|diagnostics| {
                        diagnostics.phase = McpGatewayProviderPhase::Failed;
                        diagnostics.failure_stage =
                            Some(provider_failure_stage(error.code).to_string());
                        diagnostics.error_code = Some(error.code.to_string());
                        diagnostics.process_alive = false;
                        diagnostics.transport_connected = false;
                        diagnostics.protocol_initialized = false;
                        diagnostics.tools_discovered = false;
                    });
                    self.lifecycle
                        .store(PROVIDER_CONNECTION_RETIRED, Ordering::SeqCst);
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
            self.lifecycle
                .store(PROVIDER_CONNECTION_RETIRED, Ordering::SeqCst);
            if let Some(mut connection) = session.take() {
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
            self.lifecycle
                .store(PROVIDER_CONNECTION_RETIRED, Ordering::SeqCst);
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
        if is_sensitive_env_key(destination) || is_sensitive_env_key(source) {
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
        reader_fault: Arc<Mutex<Option<ReaderFault>>>,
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
        async move {
            outgoing.send(item).await.map_err(|_| {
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
                    *self
                        .reader_fault
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(fault);
                    None
                }
                None => None,
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        async { Ok(()) }
    }
}

impl ProviderConnection {
    fn spawn(
        config: &McpGatewayProviderConfig,
        timeout: Duration,
        diagnostics: Arc<Mutex<McpGatewayProviderDiagnostics>>,
    ) -> Result<Self, ProviderFailure> {
        // Resolve the complete operator-declared execution context before
        // creating the child. Missing env sources or unavailable cwd therefore
        // cannot produce a partially initialized provider process.
        let environment = resolve_provider_environment(config)?;
        let redaction = build_stderr_redaction_context(config, &environment);
        let cwd = resolve_provider_cwd(config)?;
        let mut command = Command::new(&config.executable);
        command
            .args(&config.args)
            // Never inherit the Runner process environment implicitly. The
            // resolved environment below is limited to explicit env_from_env
            // mappings plus the minimal non-secret Windows OS bootstrap.
            .env_clear();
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
        let mut child = ManagedChild::spawn_background(&mut command)
            .map_err(|_| ProviderFailure::before_send("provider_spawn_failed"))?;
        update_provider_diagnostics(&diagnostics, |snapshot| {
            snapshot.phase = McpGatewayProviderPhase::Spawned;
            snapshot.process_alive = true;
            snapshot.transport_connected = false;
            snapshot.protocol_initialized = false;
            snapshot.tools_discovered = false;
        });

        let stdin = child
            .child_mut()
            .stdin
            .take()
            .ok_or_else(|| ProviderFailure::before_send("provider_stdio_unavailable"))?;
        let stdout = child
            .child_mut()
            .stdout
            .take()
            .ok_or_else(|| ProviderFailure::before_send("provider_stdio_unavailable"))?;
        let stderr = child
            .child_mut()
            .stderr
            .take()
            .ok_or_else(|| ProviderFailure::before_send("provider_stdio_unavailable"))?;

        // Both directions use bounded Tokio channels. Blocking OS pipe I/O is
        // confined to dedicated threads; RMCP owns JSON-RPC correlation,
        // notifications, server requests, cancellation, and protocol lifecycle.
        let (incoming_sender, incoming_receiver) = tokio::sync::mpsc::channel(8);
        let (outgoing_sender, outgoing_receiver) = tokio::sync::mpsc::channel(8);
        let reader_fault = Arc::new(Mutex::new(None));

        let stdout_sender = incoming_sender.clone();
        std::thread::Builder::new()
            .name(format!("wc-mcp-{}", config.id))
            .spawn(move || provider_stdout_reader(stdout, stdout_sender))
            .map_err(|_| ProviderFailure::before_send("provider_reader_unavailable"))?;

        let writer_sender = incoming_sender.clone();
        std::thread::Builder::new()
            .name(format!("wc-mcp-stdin-{}", config.id))
            .spawn(move || provider_stdin_writer(stdin, outgoing_receiver, writer_sender))
            .map_err(|_| ProviderFailure::before_send("provider_writer_unavailable"))?;

        let stderr_diagnostics = Arc::clone(&diagnostics);
        std::thread::Builder::new()
            .name(format!("wc-mcp-stderr-{}", config.id))
            .spawn(move || provider_stderr_reader(stderr, stderr_diagnostics, redaction))
            .map_err(|_| ProviderFailure::before_send("provider_reader_unavailable"))?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|_| ProviderFailure::before_send("provider_runtime_unavailable"))?;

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

        let initialized = runtime.block_on(async {
            tokio::time::timeout(timeout, client_config.serve(transport)).await
        });
        let client = match initialized {
            Ok(Ok(client)) => client,
            Ok(Err(_)) => {
                let code = reader_fault
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
                    .map(reader_fault_code)
                    .unwrap_or("provider_initialize_invalid");
                update_provider_diagnostics(&diagnostics, |snapshot| {
                    snapshot.phase = McpGatewayProviderPhase::Failed;
                    snapshot.failure_stage = Some("initialize".to_string());
                    snapshot.error_code = Some(code.to_string());
                    snapshot.process_alive = true;
                    snapshot.transport_connected = false;
                    snapshot.protocol_initialized = false;
                    snapshot.tools_discovered = false;
                });
                return Err(ProviderFailure::before_send(code));
            }
            Err(_) => {
                update_provider_diagnostics(&diagnostics, |snapshot| {
                    snapshot.phase = McpGatewayProviderPhase::Failed;
                    snapshot.failure_stage = Some("initialize".to_string());
                    snapshot.error_code = Some("provider_timeout".to_string());
                    snapshot.process_alive = true;
                    snapshot.transport_connected = false;
                    snapshot.protocol_initialized = false;
                    snapshot.tools_discovered = false;
                });
                return Err(ProviderFailure::before_send("provider_timeout"));
            }
        };

        let peer_info = client
            .peer()
            .peer_info()
            .ok_or_else(|| ProviderFailure::before_send("provider_initialize_invalid"))?;
        let negotiated_version = peer_info.protocol_version.clone();
        if !ProtocolVersion::KNOWN_VERSIONS.contains(&negotiated_version)
            || !negotiated_version.has_initialize()
        {
            update_provider_diagnostics(&diagnostics, |snapshot| {
                snapshot.phase = McpGatewayProviderPhase::Failed;
                snapshot.failure_stage = Some("initialize".to_string());
                snapshot.error_code = Some("provider_protocol_version_unsupported".to_string());
                snapshot.process_alive = true;
                snapshot.transport_connected = true;
                snapshot.protocol_initialized = false;
            });
            return Err(ProviderFailure::before_send(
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
            update_provider_diagnostics(&diagnostics, |snapshot| {
                snapshot.phase = McpGatewayProviderPhase::Failed;
                snapshot.failure_stage = Some("initialize".to_string());
                snapshot.error_code = Some("provider_initialize_invalid".to_string());
                snapshot.process_alive = true;
                snapshot.transport_connected = true;
                snapshot.protocol_initialized = false;
            });
            return Err(ProviderFailure::before_send("provider_initialize_invalid"));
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

        Ok(Self {
            client,
            runtime,
            child,
            reader_fault,
            diagnostics,
            terminated: false,
        })
    }

    fn tools_list(
        &mut self,
        timeout: Duration,
        max_description_bytes: usize,
    ) -> Result<Vec<McpGatewayTool>, ProviderFailure> {
        update_provider_diagnostics(&self.diagnostics, |snapshot| {
            snapshot.phase = McpGatewayProviderPhase::Listing;
        });
        let response = self.runtime.block_on(async {
            tokio::time::timeout(
                timeout,
                self.client
                    .peer()
                    .list_all_tools_with_max_pages(MCP_GATEWAY_MAX_TOOLS_LIST_PAGES),
            )
            .await
        });
        let listed = match response {
            Err(_) => {
                self.record_failure("tools_list", "provider_timeout", true);
                return Err(ProviderFailure::after_send("provider_timeout"));
            }
            Ok(Err(error)) => {
                return Err(self.service_failure(error, "tools_list", "invalid_provider_tools"));
            }
            Ok(Ok(listed)) => listed,
        };
        let result = serde_json::to_value(&listed.items)
            .map(|tools| json!({ "tools": tools }))
            .map_err(|_| ProviderFailure::completed("invalid_provider_tools"))?;
        let tools = parse_provider_tools(result, max_description_bytes);
        match tools {
            Ok(tools) => {
                update_provider_diagnostics(&self.diagnostics, |snapshot| {
                    snapshot.phase = McpGatewayProviderPhase::Ready;
                    snapshot.tools_discovered = true;
                    snapshot.failure_stage = None;
                    snapshot.error_code = None;
                });
                Ok(tools)
            }
            Err(error) => {
                self.record_failure("tools_list", error.code, false);
                Err(error)
            }
        }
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
        let response = self.runtime.block_on(async {
            tokio::time::timeout(timeout, self.client.peer().call_tool(params)).await
        });
        let provider_result = match response {
            Err(_) => {
                self.record_failure("tools_call", "provider_timeout", true);
                return Err(ProviderFailure::after_send("provider_timeout"));
            }
            Ok(Err(error)) => {
                return Err(self.service_failure(error, "tools_call", "invalid_provider_result"));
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
                    self.record_failure("tools_call", "unsupported_provider_content", false);
                    return Err(ProviderFailure::completed("unsupported_provider_content"));
                }
                ContentBlock::ResourceLink(_) if !allow_resource_links => {
                    self.record_failure("tools_call", "unsupported_provider_content", false);
                    return Err(ProviderFailure::completed("unsupported_provider_content"));
                }
                ContentBlock::Audio(_) => {
                    self.record_failure("tools_call", "unsupported_provider_content", false);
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
            self.record_failure("tools_call", "invalid_provider_result", false);
            return Err(ProviderFailure::completed("invalid_provider_result"));
        }
        update_provider_diagnostics(&self.diagnostics, |snapshot| {
            snapshot.phase = McpGatewayProviderPhase::Ready;
            snapshot.tools_discovered = true;
            snapshot.last_successful_call_unix_ms = Some(current_unix_ms());
            snapshot.failure_stage = None;
            snapshot.error_code = None;
        });
        Ok(result)
    }

    fn service_failure(
        &self,
        error: ServiceError,
        stage: &str,
        unexpected_code: &'static str,
    ) -> ProviderFailure {
        let failure = if let Some(fault) = self
            .reader_fault
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            ProviderFailure::after_send(reader_fault_code(fault))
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
        self.record_failure(stage, failure.code, failure.fatal);
        failure
    }

    fn record_failure(&self, stage: &str, code: &'static str, fatal: bool) {
        update_provider_diagnostics(&self.diagnostics, |snapshot| {
            snapshot.phase = if fatal {
                McpGatewayProviderPhase::Failed
            } else {
                McpGatewayProviderPhase::Ready
            };
            snapshot.failure_stage = Some(stage.to_string());
            snapshot.error_code = Some(code.to_string());
        });
    }

    fn terminate(&mut self) {
        if self.terminated {
            return;
        }
        self.terminated = true;
        // ManagedChild remains the sole process-tree owner. Termination and
        // reaping share one bounded deadline; the RMCP service/runtime are
        // dropped immediately afterward and never outlive this child.
        let deadline = Instant::now() + Duration::from_secs(1);
        let _ = self.child.terminate_tree();
        let _ = self
            .child
            .wait_tree_exit(deadline.saturating_duration_since(Instant::now()));
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10).min(remaining));
                }
            }
        }
        update_provider_diagnostics(&self.diagnostics, |snapshot| {
            snapshot.phase = McpGatewayProviderPhase::Retired;
            snapshot.process_alive = false;
            snapshot.transport_connected = false;
            snapshot.protocol_initialized = false;
            snapshot.tools_discovered = false;
        });
    }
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
    }
}

fn provider_failure_stage(code: &str) -> &'static str {
    if code.contains("initialize")
        || code.contains("protocol_version")
        || code == "provider_timeout"
    {
        "initialize"
    } else if code.contains("spawn")
        || code.contains("stdio")
        || code.contains("reader")
        || code.contains("writer")
        || code.contains("runtime")
        || code.contains("env_")
        || code.contains("cwd")
    {
        "spawn"
    } else {
        "transport"
    }
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn update_provider_diagnostics(
    diagnostics: &Arc<Mutex<McpGatewayProviderDiagnostics>>,
    update: impl FnOnce(&mut McpGatewayProviderDiagnostics),
) {
    let mut snapshot = diagnostics
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    update(&mut snapshot);
}

fn build_stderr_redaction_context(
    config: &McpGatewayProviderConfig,
    environment: &[(String, std::ffi::OsString)],
) -> StderrRedactionContext {
    let mut secrets = environment
        .iter()
        .map(|(_, value)| value.to_string_lossy().into_owned())
        .filter(|value| value.len() >= 4)
        .collect::<Vec<_>>();
    secrets.extend(
        config
            .args
            .iter()
            .filter(|argument| argument.len() >= 4)
            .cloned(),
    );
    secrets.sort_by_key(|value| std::cmp::Reverse(value.len()));
    secrets.dedup();

    let mut paths = vec![config.executable.clone()];
    if let Some(cwd) = config.cwd.as_ref() {
        paths.push(cwd.clone());
    }
    if let Ok(current_dir) = std::env::current_dir() {
        paths.push(current_dir.to_string_lossy().into_owned());
    }
    for key in [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
    ] {
        if let Some(value) = std::env::var_os(key) {
            let value = value.to_string_lossy().into_owned();
            if !value.is_empty() {
                paths.push(value);
            }
        }
    }
    paths.sort_by_key(|value| std::cmp::Reverse(value.len()));
    paths.dedup();
    StderrRedactionContext { secrets, paths }
}

fn redact_stderr_line(line: &str, context: &StderrRedactionContext) -> String {
    let mut redacted = line.to_string();
    for secret in &context.secrets {
        if !secret.is_empty() {
            redacted = redacted.replace(secret, "[REDACTED]");
        }
    }
    for path in &context.paths {
        if !path.is_empty() {
            redacted = redacted.replace(path, "[PATH]");
        }
    }
    for prefix in [
        "authorization: bearer ",
        "bearer ",
        "access_token=",
        "refresh_token=",
        "token=",
        "api_key=",
        "apikey=",
        "password=",
        "secret=",
    ] {
        redact_value_after_prefix(&mut redacted, prefix);
    }
    for prefix in [
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "sk-",
        "ya29.",
    ] {
        redact_token_prefix(&mut redacted, prefix);
    }
    let mut safe = redacted
        .chars()
        .filter(|character| !character.is_control() || *character == '\t')
        .collect::<String>();
    truncate_utf8(&mut safe, 2048);
    safe
}

fn redact_value_after_prefix(value: &mut String, prefix: &str) {
    let lower = value.to_ascii_lowercase();
    let Some(index) = lower.find(prefix) else {
        return;
    };
    let start = index + prefix.len();
    let end = value[start..]
        .find(|character: char| {
            character.is_whitespace() || matches!(character, ',' | ';' | '"' | '\'' | '&')
        })
        .map(|offset| start + offset)
        .unwrap_or(value.len());
    if end > start {
        value.replace_range(start..end, "[REDACTED]");
    }
}

fn redact_token_prefix(value: &mut String, prefix: &str) {
    let Some(start) = value.find(prefix) else {
        return;
    };
    let end = value[start..]
        .find(|character: char| {
            character.is_whitespace() || matches!(character, ',' | ';' | '"' | '\'' | '&')
        })
        .map(|offset| start + offset)
        .unwrap_or(value.len());
    value.replace_range(start..end, "[REDACTED]");
}

fn truncate_utf8(value: &mut String, max_bytes: usize) {
    if value.len() <= max_bytes {
        return;
    }
    let mut boundary = max_bytes;
    while !value.is_char_boundary(boundary) {
        boundary -= 1;
    }
    value.truncate(boundary);
}

#[derive(Default)]
struct UnsolicitedWindow {
    start: Option<Instant>,
    count: usize,
}

impl UnsolicitedWindow {
    fn exceeded(&mut self, now: Instant) -> bool {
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

    fn reset(&mut self) {
        self.start = None;
        self.count = 0;
    }
}

fn provider_stdout_reader(
    stdout: ChildStdout,
    sender: tokio::sync::mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
) {
    let mut reader = BufReader::new(stdout);
    let mut unsolicited_window = UnsolicitedWindow::default();
    loop {
        let line = match read_bounded_line(&mut reader) {
            Ok(Some(line)) => line,
            Ok(None) => {
                send_provider_reader_fault(&sender, ReaderFault::Eof);
                return;
            }
            Err(fault) => {
                send_provider_reader_fault(&sender, fault);
                return;
            }
        };
        let value = match serde_json::from_slice::<Value>(&line) {
            Ok(value) => value,
            Err(_) => {
                send_provider_reader_fault(&sender, ReaderFault::Malformed);
                return;
            }
        };
        if is_provider_notification(&value) || provider_request_id(&value).is_some() {
            if unsolicited_window.exceeded(Instant::now()) {
                send_provider_reader_fault(&sender, ReaderFault::NotificationFlood);
                return;
            }
        } else {
            unsolicited_window.reset();
        }
        // Validate the initialize result before handing it to rmcp. The SDK
        // sends notifications/initialized as part of serve(); accepting an
        // unknown version here would otherwise emit that notification before
        // the Gateway's post-initialize defense-in-depth check can reject it.
        if let Some(protocol_version) = value
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str)
        {
            let supported = ProtocolVersion::KNOWN_VERSIONS
                .iter()
                .find(|known| known.to_string() == protocol_version)
                .is_some_and(ProtocolVersion::has_initialize);
            if !supported {
                send_provider_reader_fault(&sender, ReaderFault::UnsupportedProtocolVersion);
                return;
            }
        }
        let message = match serde_json::from_value::<RxJsonRpcMessage<RoleClient>>(value) {
            Ok(message) => message,
            Err(_) => {
                send_provider_reader_fault(&sender, ReaderFault::Malformed);
                return;
            }
        };
        if sender.blocking_send(Ok(message)).is_err() {
            return;
        }
    }
}

fn send_provider_reader_fault(
    sender: &tokio::sync::mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
    fault: ReaderFault,
) {
    let _ = sender.blocking_send(Err(fault));
}

fn provider_stdin_writer(
    mut stdin: ChildStdin,
    mut receiver: tokio::sync::mpsc::Receiver<TxJsonRpcMessage<RoleClient>>,
    fault_sender: tokio::sync::mpsc::Sender<Result<RxJsonRpcMessage<RoleClient>, ReaderFault>>,
) {
    while let Some(message) = receiver.blocking_recv() {
        let mut encoded = match serde_json::to_vec(&message) {
            Ok(encoded) => encoded,
            Err(_) => {
                send_provider_reader_fault(&fault_sender, ReaderFault::Stdin);
                return;
            }
        };
        if encoded.len() > MCP_GATEWAY_MAX_MESSAGE_BYTES {
            send_provider_reader_fault(&fault_sender, ReaderFault::TooLarge);
            return;
        }
        encoded.push(b'\n');
        if stdin.write_all(&encoded).is_err() {
            send_provider_reader_fault(&fault_sender, ReaderFault::Stdin);
            return;
        }
    }
}

fn provider_stderr_reader(
    mut stderr: ChildStderr,
    diagnostics: Arc<Mutex<McpGatewayProviderDiagnostics>>,
    redaction: StderrRedactionContext,
) {
    const MAX_STDERR_LINE_BYTES: usize = 4096;
    let mut line = Vec::with_capacity(1024);
    let mut truncated = false;
    let mut chunk = [0u8; 4096];
    loop {
        let read = match stderr.read(&mut chunk) {
            Ok(0) => {
                if !line.is_empty() || truncated {
                    append_stderr_line(&diagnostics, &redaction, &line, truncated);
                }
                return;
            }
            Ok(read) => read,
            Err(_) => return,
        };
        for byte in &chunk[..read] {
            if *byte == b'\n' {
                append_stderr_line(&diagnostics, &redaction, &line, truncated);
                line.clear();
                truncated = false;
            } else if !truncated {
                if line.len() < MAX_STDERR_LINE_BYTES {
                    line.push(*byte);
                } else {
                    truncated = true;
                }
            }
        }
    }
}

fn append_stderr_line(
    diagnostics: &Arc<Mutex<McpGatewayProviderDiagnostics>>,
    redaction: &StderrRedactionContext,
    raw_line: &[u8],
    truncated: bool,
) {
    let mut line = String::from_utf8_lossy(raw_line)
        .trim_end_matches('\r')
        .to_string();
    if truncated {
        line.push_str(" [line truncated]");
    }
    let line = redact_stderr_line(&line, redaction);
    let mut snapshot = diagnostics
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut lines = snapshot
        .stderr_tail
        .as_deref()
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect::<VecDeque<_>>();
    lines.push_back(line);
    loop {
        let bytes = lines.iter().map(String::len).sum::<usize>() + lines.len().saturating_sub(1);
        if lines.len() <= MCP_GATEWAY_MAX_PROVIDER_STDERR_LINES
            && bytes <= MCP_GATEWAY_MAX_PROVIDER_STDERR_BYTES
        {
            break;
        }
        if lines.pop_front().is_none() {
            break;
        }
    }
    let joined = lines.into_iter().collect::<Vec<_>>().join("\n");
    snapshot.stderr_tail = (!joined.is_empty()).then_some(joined);
}

fn provider_request_id(message: &Value) -> Option<Value> {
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

fn is_provider_notification(message: &Value) -> bool {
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
