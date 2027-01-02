//! Safe fetch ReadableStream SSE endpoint for principal-scoped Control-Plane
//! transitions. Authentication is limited to Authorization or the HttpOnly
//! session cookie validated by `AuthMiddleware`; URL query credentials are
//! rejected fail-closed by middleware and re-checked here.

use salvo::prelude::*;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::broadcast::error::RecvError;

const SEND_TIMEOUT: Duration = Duration::from_secs(15);

use super::{prepared_read, require_communication_read, RuntimeConsoleError};
use crate::control_plane::{BufferedControlPlaneEvent, ControlPlaneEvent};
use crate::tool_runtime::console_communication_principal;

const MAX_CONCURRENT_STREAMS: usize = 32;
const MAX_CONCURRENT_STREAMS_PER_PRINCIPAL: usize = 4;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

static ACTIVE_STREAMS: AtomicUsize = AtomicUsize::new(0);
static PRINCIPAL_STREAMS: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();

struct StreamPermit {
    principal_key: String,
}

impl StreamPermit {
    fn acquire(principal_key: String) -> Option<Self> {
        let mut map = PRINCIPAL_STREAMS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .ok()?;
        let per_principal = map.get(&principal_key).copied().unwrap_or(0);
        if per_principal >= MAX_CONCURRENT_STREAMS_PER_PRINCIPAL {
            return None;
        }
        let current = ACTIVE_STREAMS.try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
            (value < MAX_CONCURRENT_STREAMS).then_some(value + 1)
        });
        if current.is_err() {
            return None;
        }
        *map.entry(principal_key.clone()).or_insert(0) += 1;
        Some(Self { principal_key })
    }
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        ACTIVE_STREAMS.fetch_sub(1, Ordering::AcqRel);
        if let Ok(mut map) = PRINCIPAL_STREAMS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
        {
            if let Some(count) = map.get_mut(&self.principal_key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.principal_key);
                }
            }
        }
    }
}

fn reject_query_credentials(req: &Request) -> Result<Option<u64>, RuntimeConsoleError> {
    let Some(query) = req.uri().query() else {
        return Ok(None);
    };
    let mut cursor = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let key = pair.split('=').next().unwrap_or(pair).trim();
        let lower = key.to_ascii_lowercase();
        if lower == "cursor" {
            let value = pair.split_once('=').map(|(_, value)| value).unwrap_or("");
            cursor = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| RuntimeConsoleError::Invalid)?,
            );
            continue;
        }
        let credential_like = lower.contains("token")
            || lower.contains("secret")
            || lower.contains("key")
            || lower.contains("auth")
            || lower.contains("session")
            || lower.contains("password")
            || lower.contains("credential");
        if credential_like {
            return Err(RuntimeConsoleError::Request {
                status: 400,
                message: "runtime console event streams reject URL query credentials",
            });
        }
        return Err(RuntimeConsoleError::Invalid);
    }
    Ok(cursor)
}

fn event_owner(event: &ControlPlaneEvent) -> Option<(&str, &str)> {
    match event {
        ControlPlaneEvent::PlanStateChanged {
            owner_principal_kind,
            owner_principal_digest,
            ..
        }
        | ControlPlaneEvent::TaskStateChanged {
            owner_principal_kind,
            owner_principal_digest,
            ..
        }
        | ControlPlaneEvent::ApprovalChanged {
            owner_principal_kind,
            owner_principal_digest,
            ..
        } => Some((
            owner_principal_kind.as_str(),
            owner_principal_digest.as_str(),
        )),
    }
}

fn event_name(event: &ControlPlaneEvent) -> &'static str {
    match event {
        ControlPlaneEvent::PlanStateChanged { .. } => "plan_state_changed",
        ControlPlaneEvent::TaskStateChanged { .. } => "task_state_changed",
        ControlPlaneEvent::ApprovalChanged { .. } => "approval_changed",
    }
}

fn belongs_to_principal(event: &ControlPlaneEvent, kind: &str, digest: &str) -> bool {
    event_owner(event)
        .is_some_and(|(owner_kind, owner_digest)| owner_kind == kind && owner_digest == digest)
}

fn scrub_payload(runtime: &crate::tool_runtime::ToolRuntime, value: &Value) -> Option<String> {
    let mut text = serde_json::to_string(value).ok()?;
    runtime.scrub_console_outbound_text(&mut text).ok()?;
    // Redaction is designed to preserve JSON, but re-parse defensively so a
    // malformed scrub can never escape the gate.
    serde_json::from_str::<Value>(&text).ok()?;
    Some(text)
}

fn render_event(
    runtime: &crate::tool_runtime::ToolRuntime,
    buffered: &BufferedControlPlaneEvent,
) -> Option<String> {
    let data = scrub_payload(runtime, &serde_json::to_value(&buffered.event).ok()?)?;
    Some(format!(
        "id: {}\nevent: {}\ndata: {}\n\n",
        buffered.seq,
        event_name(&buffered.event),
        data
    ))
}

fn render_lagged(
    runtime: &crate::tool_runtime::ToolRuntime,
    missed: Option<u64>,
) -> Option<String> {
    let mut payload = json!({"type": "lagged", "notice": "cursor_expired_or_slow_consumer"});
    if let Some(missed) = missed {
        payload["missed"] = json!(missed);
    }
    let data = scrub_payload(runtime, &payload)?;
    Some(format!("event: lagged\ndata: {data}\n\n"))
}

#[handler]
pub(crate) async fn stream(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    if let Err(error) = stream_impl(req, depot, res).await {
        super::render_error(res, error);
    }
}

async fn stream_impl(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
) -> Result<(), RuntimeConsoleError> {
    let query_cursor = reject_query_credentials(req)?;
    let (runtime, auth) = prepared_read(req, depot).await?;
    require_communication_read(&auth)?;
    let principal =
        console_communication_principal(&auth).map_err(|_| RuntimeConsoleError::Request {
            status: 403,
            message: "Communication principal unavailable",
        })?;
    let cursor = match req
        .headers()
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(raw) => Some(
            raw.parse::<u64>()
                .map_err(|_| RuntimeConsoleError::Invalid)?,
        ),
        None => query_cursor,
    };
    let control_plane = runtime
        .console_control_plane_runtime()
        .or_else(crate::control_plane::active_runtime)
        .ok_or(RuntimeConsoleError::Request {
            status: 503,
            message: "Control-plane event stream unavailable",
        })?;
    let principal_key = format!("{}:{}", principal.kind, principal.digest);
    let Some(permit) = StreamPermit::acquire(principal_key) else {
        return Err(RuntimeConsoleError::Request {
            status: 503,
            message: "Too many concurrent runtime console event streams",
        });
    };

    // Subscribe BEFORE replaying history so no event can be lost between the
    // snapshot and the live subscription. Duplicates are skipped by seq.
    let mut receiver = control_plane.subscribe_buffered();
    let (replay, cursor_lagged) = control_plane.replay_events_after(cursor);
    let cancel = control_plane.cancellation_token();
    let owner_kind = principal.kind.clone();
    let owner_digest = principal.digest.clone();

    res.status_code(StatusCode::OK);
    res.headers_mut().insert(
        "content-type",
        salvo::http::HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    res.headers_mut().insert(
        "cache-control",
        salvo::http::HeaderValue::from_static("no-cache, no-transform"),
    );
    res.headers_mut().insert(
        "x-accel-buffering",
        salvo::http::HeaderValue::from_static("no"),
    );
    let mut sender = res.channel();

    tokio::spawn(async move {
        let _permit = permit;
        let mut ready = Vec::with_capacity(replay.len() + 2);
        if cursor_lagged {
            if let Some(frame) = render_lagged(&runtime, None) {
                ready.push(frame);
            }
        }
        let mut last_seq = if cursor_lagged {
            replay.last().map(|entry| entry.seq).unwrap_or(0)
        } else {
            cursor.unwrap_or(0)
        };
        for buffered in &replay {
            if belongs_to_principal(&buffered.event, &owner_kind, &owner_digest) {
                if let Some(frame) = render_event(&runtime, buffered) {
                    ready.push(frame);
                }
                last_seq = last_seq.max(buffered.seq);
            }
        }
        for frame in ready {
            if !matches!(
                tokio::time::timeout(SEND_TIMEOUT, sender.send_data(frame)).await,
                Ok(Ok(()))
            ) {
                return;
            }
        }

        let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
        heartbeat.tick().await;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    break;
                }
                _ = heartbeat.tick() => {
                    if !matches!(
                        tokio::time::timeout(SEND_TIMEOUT, sender.send_data(": heartbeat\n\n")).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                received = receiver.recv() => {
                    match received {
                        Ok(buffered) => {
                            if buffered.seq <= last_seq {
                                continue;
                            }
                            last_seq = buffered.seq;
                            if !belongs_to_principal(&buffered.event, &owner_kind, &owner_digest) {
                                continue;
                            }
                            let Some(frame) = render_event(&runtime, &buffered) else {
                                continue;
                            };
                            if !matches!(
                                tokio::time::timeout(SEND_TIMEOUT, sender.send_data(frame)).await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {
                            let Some(frame) = render_lagged(&runtime, None) else {
                                continue;
                            };
                            if !matches!(
                                tokio::time::timeout(SEND_TIMEOUT, sender.send_data(frame)).await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    Ok(())
}
