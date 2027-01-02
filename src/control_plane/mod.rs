//! Phase 3 control-plane runtime.
//!
//! The runtime is a thin, durable orchestration layer over `webcodex-store`.
//! Lifecycle authority stays in the store (`BEGIN IMMEDIATE` fences), while
//! this module owns scheduling, projection, recovery, verification orchestration
//! and bounded event delivery. Background owners are started only by server
//! startup after `ServerInstanceGuard::acquire`.

pub mod budget_manager;
pub mod planner;
pub mod recovery_controller;
pub mod scheduler;
pub mod state_projection;
pub mod task_coordinator;
pub mod verification_controller;
pub mod worker_manager;
pub mod worktree_coordinator;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, Notify};
use webcodex_core::control_plane::{ControlPlaneTaskState, PlanApprovalOriginBinding};

/// Minimal cooperative shutdown token shared by background control-plane tasks.
#[derive(Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub async fn cancelled(&self) {
        while !self.is_cancelled() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

pub use state_projection::{project_plan_state, project_task_state};

/// Default bounded broadcast capacity for Wave 3 SSE consumers.
pub const DEFAULT_EVENT_CAPACITY: usize = 256;
/// Bounded retention cleanup cap per tick (Charter §4 Wave 2).
pub const MAX_RETENTION_ROWS_PER_TICK: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlaneConfig {
    /// Kill switch: `WEBCODEX_CONTROL_PLANE_SCHEDULER=off` disables background
    /// scheduler and recovery ticks while keeping explicit APIs functional.
    pub scheduler_enabled: bool,
    pub tick_interval: Duration,
    pub max_concurrent_workers: usize,
    pub retention_rows_per_tick: usize,
    pub event_capacity: usize,
}

impl Default for ControlPlaneConfig {
    fn default() -> Self {
        Self {
            scheduler_enabled: true,
            tick_interval: Duration::from_millis(500),
            max_concurrent_workers: 4,
            retention_rows_per_tick: MAX_RETENTION_ROWS_PER_TICK,
            event_capacity: DEFAULT_EVENT_CAPACITY,
        }
    }
}

impl ControlPlaneConfig {
    pub fn from_env() -> Self {
        let mut config = Self::default();
        let raw = std::env::var("WEBCODEX_CONTROL_PLANE_SCHEDULER").unwrap_or_default();
        if raw.trim().eq_ignore_ascii_case("off")
            || raw.trim().eq_ignore_ascii_case("false")
            || raw.trim() == "0"
        {
            config.scheduler_enabled = false;
        }
        if let Ok(raw) = std::env::var("WEBCODEX_CONTROL_PLANE_MAX_WORKERS") {
            if let Ok(value) = raw.trim().parse::<usize>() {
                if (1..=64).contains(&value) {
                    config.max_concurrent_workers = value;
                }
            }
        }
        config
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlPlaneEvent {
    PlanStateChanged {
        plan_id: String,
        state: ControlPlaneTaskState,
        owner_principal_kind: String,
        owner_principal_digest: String,
    },
    TaskStateChanged {
        task_id: String,
        state: ControlPlaneTaskState,
        owner_principal_kind: String,
        owner_principal_digest: String,
    },
    ApprovalChanged {
        approval_id: String,
        approval_origin: String,
        owner_principal_kind: String,
        owner_principal_digest: String,
    },
}

/// One sequenced event retained for bounded SSE cursor replay.
#[derive(Debug, Clone, Serialize)]
pub struct BufferedControlPlaneEvent {
    pub seq: u64,
    pub event: ControlPlaneEvent,
}

struct EventHistory {
    entries: VecDeque<BufferedControlPlaneEvent>,
    evicted_through: u64,
}

static ACTIVE_RUNTIME: OnceLock<std::sync::Mutex<Weak<ControlPlaneRuntime>>> = OnceLock::new();

/// Register the process-local runtime handle for approval wakes.
pub fn register_active_runtime(runtime: &Arc<ControlPlaneRuntime>) {
    let cell = ACTIVE_RUNTIME.get_or_init(|| std::sync::Mutex::new(Weak::new()));
    if let Ok(mut guard) = cell.lock() {
        *guard = Arc::downgrade(runtime);
    }
}

/// Return the active runtime handle when one has been constructed.
pub fn active_runtime() -> Option<Arc<ControlPlaneRuntime>> {
    ACTIVE_RUNTIME
        .get()
        .and_then(|cell| cell.lock().ok().and_then(|guard| guard.upgrade()))
}

/// Shared handle for the durable control plane.
pub struct ControlPlaneRuntime {
    db: Arc<webcodex_store::Database>,
    config: ControlPlaneConfig,
    events: broadcast::Sender<ControlPlaneEvent>,
    buffered_events: broadcast::Sender<BufferedControlPlaneEvent>,
    next_event_seq: AtomicU64,
    history: Mutex<EventHistory>,
    history_capacity: usize,
    wake: Notify,
    cancel: CancellationToken,
}

impl ControlPlaneRuntime {
    pub fn new(db: Arc<webcodex_store::Database>, config: ControlPlaneConfig) -> Arc<Self> {
        let capacity = config.event_capacity.clamp(16, 4096);
        let (events, _) = broadcast::channel(capacity);
        let (buffered_events, _) = broadcast::channel(capacity);
        let cancel = CancellationToken::new();
        let runtime = Arc::new(Self {
            db,
            config,
            events,
            buffered_events,
            next_event_seq: AtomicU64::new(0),
            history: Mutex::new(EventHistory {
                entries: VecDeque::with_capacity(capacity),
                evicted_through: 0,
            }),
            history_capacity: capacity,
            wake: Notify::new(),
            cancel,
        });
        register_active_runtime(&runtime);
        runtime
    }

    pub fn db(&self) -> &Arc<webcodex_store::Database> {
        &self.db
    }

    pub fn config(&self) -> &ControlPlaneConfig {
        &self.config
    }

    pub fn scheduler_enabled(&self) -> bool {
        self.config.scheduler_enabled
    }

    pub fn subscribe(&self) -> broadcast::Receiver<ControlPlaneEvent> {
        self.events.subscribe()
    }

    pub fn subscribe_buffered(&self) -> broadcast::Receiver<BufferedControlPlaneEvent> {
        self.buffered_events.subscribe()
    }

    pub fn latest_event_seq(&self) -> u64 {
        self.next_event_seq.load(Ordering::Acquire)
    }

    /// Return retained events after `cursor`. The boolean is true when the
    /// bounded ring already evicted at least one event the cursor still needs.
    pub fn replay_events_after(
        &self,
        cursor: Option<u64>,
    ) -> (Vec<BufferedControlPlaneEvent>, bool) {
        let Some(cursor) = cursor else {
            return (Vec::new(), false);
        };
        let Ok(history) = self.history.lock() else {
            return (Vec::new(), true);
        };
        let latest = history
            .entries
            .back()
            .map(|entry| entry.seq)
            .unwrap_or_else(|| self.next_event_seq.load(Ordering::Acquire));
        if cursor > latest {
            return (Vec::new(), true);
        }
        let lagged = history.evicted_through > cursor;
        let events = history
            .entries
            .iter()
            .filter(|entry| entry.seq > cursor)
            .cloned()
            .collect();
        (events, lagged)
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn shutdown(&self) {
        self.cancel.cancel();
        crate::runner_session::sweep_acp_permission_owners_for_shutdown(Some(&self.db));
    }

    pub fn wake_scheduler(&self) {
        self.wake.notify_waiters();
    }

    pub fn publish(&self, event: ControlPlaneEvent) {
        if let Ok(mut history) = self.history.lock() {
            let seq = self.next_event_seq.fetch_add(1, Ordering::AcqRel) + 1;
            if history.entries.len() >= self.history_capacity {
                if let Some(evicted) = history.entries.pop_front() {
                    history.evicted_through = evicted.seq;
                }
            }
            let buffered = BufferedControlPlaneEvent {
                seq,
                event: event.clone(),
            };
            history.entries.push_back(buffered.clone());
            // Send while holding the history lock so live broadcast order
            // matches the durable ring-buffer sequence order exactly.
            let _ = self.events.send(event);
            let _ = self.buffered_events.send(buffered);
        }
    }

    pub fn emit_event(&self, event: ControlPlaneEvent) {
        self.publish(event);
    }

    pub fn emit_task_projection(&self, task_id: &str, now_unix_ms: i64) {
        if let Ok(Some(snapshot)) = self
            .db
            .load_control_plane_task_snapshot(task_id, now_unix_ms)
        {
            let state = project_task_state(&snapshot, now_unix_ms);
            let (owner_principal_kind, owner_principal_digest) = self
                .db
                .control_plane_task_owner_principal(task_id)
                .ok()
                .flatten()
                .unwrap_or_default();
            self.emit_event(ControlPlaneEvent::TaskStateChanged {
                task_id: task_id.to_string(),
                state,
                owner_principal_kind,
                owner_principal_digest,
            });
        }
    }

    pub fn emit_plan_projection(&self, plan_id: &str) {
        if let Ok(Some(snapshot)) = self.db.load_control_plane_plan_snapshot(plan_id) {
            let state = project_plan_state(&snapshot);
            let (owner_principal_kind, owner_principal_digest) = self
                .db
                .control_plane_plan_owner_principal(plan_id)
                .ok()
                .flatten()
                .unwrap_or_default();
            self.emit_event(ControlPlaneEvent::PlanStateChanged {
                plan_id: plan_id.to_string(),
                state,
                owner_principal_kind,
                owner_principal_digest,
            });
        }
    }

    pub fn emit_approval_changed(
        &self,
        approval_id: &str,
        approval_origin: &str,
        owner: Option<(String, String)>,
    ) {
        let (owner_principal_kind, owner_principal_digest) = owner.unwrap_or_default();
        self.emit_event(ControlPlaneEvent::ApprovalChanged {
            approval_id: approval_id.to_string(),
            approval_origin: approval_origin.to_string(),
            owner_principal_kind,
            owner_principal_digest,
        });
    }

    /// Resolve the durable owner principal for one approval binding.
    pub fn approval_owner_principal(&self, approval_id: &str) -> Option<(String, String)> {
        let stored = self.db.get_approval_stored(approval_id).ok().flatten()?;
        if let Some(task_id) = stored.agent_task_id.as_deref() {
            if let Ok(Some(owner)) = self.db.control_plane_task_owner_principal(task_id) {
                return Some(owner);
            }
        }
        if let Some(plan_id) = stored.control_plan_id.as_deref() {
            if let Ok(Some(owner)) = self.db.control_plane_plan_owner_principal(plan_id) {
                return Some(owner);
            }
        }
        if let Some(attempt_id) = stored.agent_task_attempt_id.as_deref() {
            if let Ok(Some((task_id, _, _))) = self.db.load_control_plane_attempt_state(attempt_id)
            {
                if let Ok(Some(owner)) = self.db.control_plane_task_owner_principal(&task_id) {
                    return Some(owner);
                }
            }
        }
        if let Some(binding) = stored.origin_binding_json.as_deref().and_then(|raw| {
            serde_json::from_str::<webcodex_core::control_plane::BudgetTopupOriginBinding>(raw).ok()
        }) {
            use webcodex_core::control_plane::BudgetScopeKind;
            match binding.scope_kind {
                BudgetScopeKind::Goal => {
                    if let Ok(Some(owner)) = self
                        .db
                        .control_plane_goal_owner_principal(&binding.scope_id)
                    {
                        return Some(owner);
                    }
                }
                BudgetScopeKind::Task => {
                    if let Ok(Some(owner)) = self
                        .db
                        .control_plane_task_owner_principal(&binding.scope_id)
                    {
                        return Some(owner);
                    }
                }
                BudgetScopeKind::Attempt => {
                    if let Ok(Some((task_id, _, _))) =
                        self.db.load_control_plane_attempt_state(&binding.scope_id)
                    {
                        if let Ok(Some(owner)) =
                            self.db.control_plane_task_owner_principal(&task_id)
                        {
                            return Some(owner);
                        }
                    }
                }
            }
        }
        None
    }

    /// Start bounded background owners. Must only be called after
    /// `ServerInstanceGuard::acquire` succeeds in server startup.
    pub fn spawn_background(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        if !self.config.scheduler_enabled {
            return Vec::new();
        }
        let scheduler_runtime = Arc::clone(self);
        let scheduler_cancel = self.cancel.clone();
        let scheduler = tokio::spawn(async move {
            let interval = scheduler_runtime.config.tick_interval;
            loop {
                if scheduler_cancel.is_cancelled() {
                    break;
                }
                let runtime = Arc::clone(&scheduler_runtime);
                let tick = tokio::task::spawn_blocking(move || {
                    let _ = runtime.scheduler().tick_once(unix_ms_now());
                });
                tokio::select! {
                    _ = tick => {}
                    _ = scheduler_cancel.cancelled() => break,
                }
                let runtime = Arc::clone(&scheduler_runtime);
                let recovery = tokio::task::spawn_blocking(move || {
                    runtime.recovery().tick_once(unix_ms_now());
                });
                tokio::select! {
                    _ = recovery => {}
                    _ = scheduler_cancel.cancelled() => break,
                }
                let runtime = Arc::clone(&scheduler_runtime);
                let retention = tokio::task::spawn_blocking(move || {
                    runtime.run_retention_sweep(unix_ms_now());
                });
                tokio::select! {
                    _ = retention => {}
                    _ = scheduler_cancel.cancelled() => break,
                }
                tokio::select! {
                    _ = scheduler_runtime.wake.notified() => {}
                    _ = tokio::time::sleep(interval) => {}
                    _ = scheduler_cancel.cancelled() => break,
                }
            }
        });
        vec![scheduler]
    }

    pub fn scheduler(&self) -> scheduler::Scheduler {
        scheduler::Scheduler::new(Arc::clone(&self.db), self.config.max_concurrent_workers)
    }

    pub fn recovery(&self) -> recovery_controller::RecoveryController {
        recovery_controller::RecoveryController::new(
            Arc::clone(&self.db),
            self.config.retention_rows_per_tick,
        )
    }

    /// Bounded live retention sweep: at most 500 expired rows per tick.
    pub fn run_retention_sweep(&self, now_unix_ms: i64) -> usize {
        let limit = self
            .config
            .retention_rows_per_tick
            .min(MAX_RETENTION_ROWS_PER_TICK);
        let cutoff = now_unix_ms.saturating_sub(24 * 60 * 60 * 1000);
        let pruned = self
            .db
            .prune_expired_control_plane_idempotency_bounded(cutoff, limit)
            .unwrap_or(0);
        let _ = self.db.purge_stale_approvals_batch(
            now_unix_ms / 1000,
            limit.min(webcodex_store::MAX_APPROVAL_LIST_LIMIT) as i64,
        );
        pruned
    }

    /// Project one task's current canonical state.
    pub fn project_task(&self, task_id: &str, now_unix_ms: i64) -> Option<ControlPlaneTaskState> {
        self.db
            .load_control_plane_task_snapshot(task_id, now_unix_ms)
            .ok()
            .flatten()
            .map(|snapshot| project_task_state(&snapshot, now_unix_ms))
    }

    /// Project one unmaterialized plan's current canonical state.
    pub fn project_plan(&self, plan_id: &str) -> Option<ControlPlaneTaskState> {
        self.db
            .load_control_plane_plan_snapshot(plan_id)
            .ok()
            .flatten()
            .map(|snapshot| project_plan_state(&snapshot))
    }

    /// Expose one plan approval binding for the LocalOperatorSession bridge.
    pub fn plan_approval_binding(
        &self,
        plan_id: &str,
    ) -> anyhow::Result<PlanApprovalOriginBinding> {
        planner::plan_approval_binding(&self.db, plan_id)
    }
}

pub fn unix_ms_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

pub fn unix_secs_now() -> i64 {
    unix_ms_now() / 1000
}

pub use planner::{request_control_plan_approval, submit_control_plan};
