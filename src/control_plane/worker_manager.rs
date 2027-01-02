//! Autonomous worker dispatch into managed worktrees.
//!
//! Workers never mutate the checkout root. Every autonomous attempt must carry
//! a managed worktree lease and an `ExecutionSecurityContext` propagated from
//! the server. This module keeps the active-run registry and delegates actual
//! runner execution through canonical tool-runtime dispatch.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use webcodex_store::Database;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveWorkerRun {
    pub task_id: String,
    pub attempt_id: String,
    pub attempt_fence: String,
    pub lease_id: String,
}

#[derive(Default)]
pub struct WorkerManager {
    active_runs: Mutex<BTreeMap<String, ActiveWorkerRun>>,
}

impl WorkerManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_count(&self) -> usize {
        self.active_runs.lock().map(|runs| runs.len()).unwrap_or(0)
    }

    pub fn register_active(&self, run: ActiveWorkerRun) {
        if let Ok(mut runs) = self.active_runs.lock() {
            runs.insert(run.task_id.clone(), run);
        }
    }

    pub fn complete_active(&self, task_id: &str) {
        if let Ok(mut runs) = self.active_runs.lock() {
            runs.remove(task_id);
        }
    }

    /// Cancel any dispatch whose durable task carries a cancel request. The
    /// durable marker is authoritative and recovery owns the terminal fence.
    pub fn cancel_requested_runs(&self, db: &Database, now_unix_ms: i64) -> usize {
        let mut cancelled = 0;
        let Ok(task_ids) = db.list_control_plane_schedulable_task_ids(256) else {
            return 0;
        };
        for task_id in task_ids {
            let Ok(Some(snapshot)) = db.load_control_plane_task_snapshot(&task_id, now_unix_ms)
            else {
                continue;
            };
            if snapshot.cancel_requested_at_unix_ms.is_some() {
                self.complete_active(&task_id);
                cancelled += 1;
            }
        }
        cancelled
    }

    pub fn dispatch_limit_reached(active: usize, max_concurrent_workers: usize) -> bool {
        active >= max_concurrent_workers
    }

    pub fn snapshot(&self) -> Vec<ActiveWorkerRun> {
        self.active_runs
            .lock()
            .map(|runs| runs.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn shared() -> Arc<Self> {
        Arc::new(Self::new())
    }

    /// Scheduler/WorkerManager autonomous dispatch uses the canonical governed
    /// ToolRuntime dispatch entry point (governance, DataEgressGate, permission,
    /// budget metering and audit are never bypassed).
    pub async fn dispatch_operation(
        runtime: &crate::tool_runtime::ToolRuntime,
        call: webcodex_tool_contracts::ToolCall,
        auth: Option<&crate::auth::AuthContext>,
    ) -> crate::tool_runtime::ToolResult {
        crate::tool_runtime::dispatch_control_plane_operation(runtime, call, auth).await
    }
}
