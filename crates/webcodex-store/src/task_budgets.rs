//! Hard per-Goal/Task/Attempt budgets, atomic worker reservation, exact-decimal
//! ACP cost watermarks and budget top-up transitions.

use crate::{Database, StoreDomain};
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use webcodex_core::control_plane::{
    BudgetExhaustionAction, BudgetScopeKind, BudgetStatus, BudgetTopupOriginBinding,
};

pub const BUDGET_ID_PREFIX: &str = "wc_budget_";
pub const DEFAULT_BUDGET_SOFT_WARN_PCT: i64 = 80;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetWorkerReservation {
    pub attempt_id: String,
    pub attempt_fence: String,
    pub reserved_at_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskBudgetRecord {
    pub budget_id: String,
    pub scope_kind: BudgetScopeKind,
    pub scope_id: String,
    pub attempt_id: Option<String>,
    pub max_concurrent_workers: i64,
    pub max_wall_time_secs: Option<i64>,
    pub max_tool_calls: Option<i64>,
    pub max_artifact_bytes: Option<i64>,
    pub max_tokens_total: Option<i64>,
    pub max_cost_usd_micros: Option<i64>,
    pub soft_warn_pct: i64,
    pub exhaustion_action: BudgetExhaustionAction,
    pub status: BudgetStatus,
    pub used_concurrent_workers: i64,
    pub used_wall_time_secs: i64,
    pub used_tool_calls: i64,
    pub used_artifact_bytes: i64,
    pub used_tokens_total: i64,
    pub used_cost_usd_micros: i64,
    pub currency: String,
    pub active_reservations: Vec<BudgetWorkerReservation>,
    pub pending_topup_approval_id: Option<String>,
    pub last_topup_approval_id: Option<String>,
    pub created_at_unix_ms: i64,
    pub updated_at_unix_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTaskBudget {
    pub scope_kind: BudgetScopeKind,
    pub scope_id: String,
    pub attempt_id: Option<String>,
    pub max_concurrent_workers: i64,
    pub max_wall_time_secs: Option<i64>,
    pub max_tool_calls: Option<i64>,
    pub max_artifact_bytes: Option<i64>,
    pub max_tokens_total: Option<i64>,
    pub max_cost_usd_micros: Option<i64>,
    pub soft_warn_pct: i64,
    pub exhaustion_action: BudgetExhaustionAction,
    pub currency: String,
}

#[derive(Debug, Clone)]
pub struct AcpRunUsageSample<'a> {
    pub run_id: &'a str,
    pub peak_context_tokens: u64,
    pub cumulative_tokens: Option<u64>,
    pub cost_usd_micros: u64,
    pub currency: &'a str,
    pub cumulative_token_usage_v1: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetRunWatermarkRecord {
    pub budget_id: String,
    pub run_id: String,
    pub peak_context_tokens: i64,
    pub cumulative_tokens: i64,
    pub cost_usd_micros: i64,
    pub currency: String,
    pub updated_at_unix_ms: i64,
}

const SELECT_COLUMNS: &str = "budget_id, scope_kind, scope_id, attempt_id, \
    max_concurrent_workers, max_wall_time_secs, max_tool_calls, max_artifact_bytes, \
    max_tokens_total, max_cost_usd_micros, soft_warn_pct, exhaustion_action, status, \
    used_concurrent_workers, used_wall_time_secs, used_tool_calls, used_artifact_bytes, \
    used_tokens_total, used_cost_usd_micros, currency, active_reservations_json, \
    pending_topup_approval_id, last_topup_approval_id, created_at_unix_ms, updated_at_unix_ms";

fn parse_scope_kind(value: &str, index: usize) -> rusqlite::Result<BudgetScopeKind> {
    match value {
        "goal" => Ok(BudgetScopeKind::Goal),
        "task" => Ok(BudgetScopeKind::Task),
        "attempt" => Ok(BudgetScopeKind::Attempt),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported budget scope kind: {other}").into(),
        )),
    }
}

fn parse_exhaustion_action(value: &str, index: usize) -> rusqlite::Result<BudgetExhaustionAction> {
    match value {
        "await_approval" => Ok(BudgetExhaustionAction::AwaitApproval),
        "fail" => Ok(BudgetExhaustionAction::Fail),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported budget exhaustion action: {other}").into(),
        )),
    }
}

fn parse_status(value: &str, index: usize) -> rusqlite::Result<BudgetStatus> {
    match value {
        "active" => Ok(BudgetStatus::Active),
        "warned" => Ok(BudgetStatus::Warned),
        "exhausted" => Ok(BudgetStatus::Exhausted),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported budget status: {other}").into(),
        )),
    }
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskBudgetRecord> {
    let raw_reservations: String = row.get(20)?;
    let active_reservations: Vec<BudgetWorkerReservation> = serde_json::from_str(&raw_reservations)
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                20,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?;
    Ok(TaskBudgetRecord {
        budget_id: row.get(0)?,
        scope_kind: parse_scope_kind(&row.get::<_, String>(1)?, 1)?,
        scope_id: row.get(2)?,
        attempt_id: row.get(3)?,
        max_concurrent_workers: row.get(4)?,
        max_wall_time_secs: row.get(5)?,
        max_tool_calls: row.get(6)?,
        max_artifact_bytes: row.get(7)?,
        max_tokens_total: row.get(8)?,
        max_cost_usd_micros: row.get(9)?,
        soft_warn_pct: row.get(10)?,
        exhaustion_action: parse_exhaustion_action(&row.get::<_, String>(11)?, 11)?,
        status: parse_status(&row.get::<_, String>(12)?, 12)?,
        used_concurrent_workers: row.get(13)?,
        used_wall_time_secs: row.get(14)?,
        used_tool_calls: row.get(15)?,
        used_artifact_bytes: row.get(16)?,
        used_tokens_total: row.get(17)?,
        used_cost_usd_micros: row.get(18)?,
        currency: row.get(19)?,
        active_reservations,
        pending_topup_approval_id: row.get(21)?,
        last_topup_approval_id: row.get(22)?,
        created_at_unix_ms: row.get(23)?,
        updated_at_unix_ms: row.get(24)?,
    })
}

fn load_budget(
    conn: &rusqlite::Connection,
    budget_id: &str,
) -> anyhow::Result<Option<TaskBudgetRecord>> {
    let sql = format!("SELECT {SELECT_COLUMNS} FROM wc_task_budgets WHERE budget_id = ?1");
    Ok(conn
        .query_row(&sql, params![budget_id], map_row)
        .optional()?)
}

fn require_positive_cap(value: Option<i64>, label: &str) -> anyhow::Result<()> {
    if let Some(value) = value {
        if value < 0 {
            anyhow::bail!("invalid_budget_{label}");
        }
    }
    Ok(())
}

fn exhausted_or_warned_status(
    previous: BudgetStatus,
    used: i64,
    cap: Option<i64>,
    soft_warn_pct: i64,
) -> BudgetStatus {
    if previous == BudgetStatus::Exhausted {
        return BudgetStatus::Exhausted;
    }
    let Some(cap) = cap else {
        return previous;
    };
    if cap >= 0 && used >= cap {
        return BudgetStatus::Exhausted;
    }
    if cap > 0 && (used as i128) * 100 >= (cap as i128) * (soft_warn_pct as i128) {
        return BudgetStatus::Warned;
    }
    previous
}

enum UsageUpdateOutcome {
    Record(TaskBudgetRecord),
    Exceeded,
}

fn apply_usage_update(
    transaction: &Transaction<'_>,
    budget_id: &str,
    column: &str,
    delta: u64,
    cap: Option<i64>,
    soft_warn_pct: i64,
    now: i64,
) -> anyhow::Result<UsageUpdateOutcome> {
    let current =
        load_budget(transaction, budget_id)?.ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
    if current.status == BudgetStatus::Exhausted {
        anyhow::bail!("budget_exhausted");
    }
    let delta = i64::try_from(delta).map_err(|_| anyhow::anyhow!("budget_usage_overflow"))?;
    let used_before: i64 = transaction.query_row(
        &format!("SELECT {column} FROM wc_task_budgets WHERE budget_id = ?1"),
        [budget_id],
        |row| row.get(0),
    )?;
    let used_after = used_before
        .checked_add(delta)
        .ok_or_else(|| anyhow::anyhow!("budget_usage_overflow"))?;
    if let Some(cap) = cap {
        if used_after > cap {
            transaction.execute(
                &format!(
                    "UPDATE wc_task_budgets
                     SET {column} = ?2, status = 'exhausted',
                         updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
                     WHERE budget_id = ?1"
                ),
                params![budget_id, used_after, now],
            )?;
            return Ok(UsageUpdateOutcome::Exceeded);
        }
    }
    let next_status = exhausted_or_warned_status(current.status, used_after, cap, soft_warn_pct);
    transaction.execute(
        &format!(
            "UPDATE wc_task_budgets
             SET {column} = ?2, status = ?3, updated_at_unix_ms = MAX(updated_at_unix_ms, ?4)
             WHERE budget_id = ?1"
        ),
        params![budget_id, used_after, next_status.as_str(), now],
    )?;
    let record =
        load_budget(transaction, budget_id)?.ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
    Ok(UsageUpdateOutcome::Record(record))
}

fn ensure_topup_target_non_terminal(
    transaction: &Transaction<'_>,
    binding: &BudgetTopupOriginBinding,
) -> anyhow::Result<()> {
    match binding.scope_kind {
        BudgetScopeKind::Goal => {
            let lifecycle: Option<String> = transaction
                .query_row(
                    "SELECT lifecycle FROM wc_goals WHERE goal_id = ?1",
                    [binding.scope_id.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            match lifecycle.as_deref() {
                Some("active") => {}
                _ => anyhow::bail!("budget_scope_terminal"),
            }
        }
        BudgetScopeKind::Task => {
            let state: Option<String> = transaction
                .query_row(
                    "SELECT state FROM wc_agent_tasks WHERE task_id = ?1",
                    [binding.scope_id.as_str()],
                    |row| row.get(0),
                )
                .optional()?;
            match state.as_deref() {
                Some("ready") | Some("active") => {}
                _ => anyhow::bail!("budget_scope_terminal"),
            }
        }
        BudgetScopeKind::Attempt => {
            let attempt_id = if binding.attempt_id.trim().is_empty() {
                binding.scope_id.as_str()
            } else {
                binding.attempt_id.as_str()
            };
            let state: Option<String> = transaction
                .query_row(
                    "SELECT state FROM wc_agent_task_attempts WHERE attempt_id = ?1",
                    [attempt_id],
                    |row| row.get(0),
                )
                .optional()?;
            match state.as_deref() {
                Some("active") | Some("expired") => {}
                _ => anyhow::bail!("budget_scope_terminal"),
            }
        }
    }
    if !binding.attempt_id.trim().is_empty() {
        let row: Option<String> = transaction
            .query_row(
                "SELECT state FROM wc_agent_task_attempts WHERE attempt_id = ?1",
                [binding.attempt_id.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(state) = row {
            if matches!(state.as_str(), "succeeded" | "failed" | "cancelled") {
                anyhow::bail!("budget_scope_terminal");
            }
        }
    }
    Ok(())
}

fn fail_task_for_budget_exceeded_in_tx(
    transaction: &Transaction<'_>,
    task_id: &str,
    now: i64,
) -> anyhow::Result<()> {
    let row: Option<(String, Option<String>)> = transaction
        .query_row(
            "SELECT state, latest_attempt_id FROM wc_agent_tasks WHERE task_id = ?1",
            [task_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((state, latest_attempt_id)) = row else {
        return Ok(());
    };
    if matches!(state.as_str(), "succeeded" | "failed" | "cancelled") {
        return Ok(());
    }
    let attempt_id = match latest_attempt_id {
        Some(attempt_id) => Some(attempt_id),
        None => transaction
            .query_row(
                "SELECT attempt_id FROM wc_agent_task_attempts
                 WHERE task_id = ?1 ORDER BY attempt_number DESC, attempt_id DESC LIMIT 1",
                [task_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?,
    };
    let Some(attempt_id) = attempt_id else {
        // A pre-attempt task cannot satisfy the terminal CHECK requiring a
        // terminal attempt for `failed`; cancel it cleanly instead of leaving
        // it actionable with a failure class.
        transaction.execute(
            "UPDATE wc_agent_tasks
             SET state = 'cancelled', terminal_attempt_id = NULL,
                 terminal_at_unix_ms = COALESCE(terminal_at_unix_ms, ?2),
                 failure_class = 'budget_exceeded',
                 cancel_reason = COALESCE(cancel_reason, 'budget_exceeded'),
                 queued_at_unix_ms = NULL,
                 updated_at_unix_ms = MAX(updated_at_unix_ms, ?2)
             WHERE task_id = ?1 AND state IN ('ready', 'active')",
            params![task_id, now],
        )?;
        return Ok(());
    };
    transaction.execute(
        "UPDATE wc_agent_task_attempts
         SET state = 'failed', terminal_at_unix_ms = COALESCE(terminal_at_unix_ms, ?2),
             failure_class = 'budget_exceeded'
         WHERE attempt_id = ?1 AND state NOT IN ('succeeded', 'failed', 'cancelled')",
        params![attempt_id, now],
    )?;
    transaction.execute(
        "UPDATE wc_agent_tasks
         SET state = 'failed', terminal_attempt_id = ?2,
             terminal_at_unix_ms = COALESCE(terminal_at_unix_ms, ?3),
             failure_class = 'budget_exceeded', queued_at_unix_ms = NULL,
             updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
         WHERE task_id = ?1 AND state IN ('ready', 'active')",
        params![task_id, attempt_id, now],
    )?;
    Ok(())
}

fn resolve_task_for_budget_binding(
    transaction: &Transaction<'_>,
    binding: &BudgetTopupOriginBinding,
) -> anyhow::Result<Option<String>> {
    let attempt_task = |attempt_id: &str| -> anyhow::Result<Option<String>> {
        Ok(transaction
            .query_row(
                "SELECT task_id FROM wc_agent_task_attempts WHERE attempt_id = ?1",
                [attempt_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?)
    };
    match binding.scope_kind {
        BudgetScopeKind::Task => Ok(Some(binding.scope_id.clone())),
        BudgetScopeKind::Attempt => {
            let attempt_id = if binding.attempt_id.trim().is_empty() {
                binding.scope_id.as_str()
            } else {
                binding.attempt_id.as_str()
            };
            attempt_task(attempt_id)
        }
        BudgetScopeKind::Goal => {
            if binding.attempt_id.trim().is_empty() {
                Ok(None)
            } else {
                attempt_task(&binding.attempt_id)
            }
        }
    }
}

pub(crate) fn create_materialized_task_budget_in_tx(
    transaction: &Transaction<'_>,
    task_id: &str,
    now: i64,
) -> anyhow::Result<String> {
    let budget_id = format!("{BUDGET_ID_PREFIX}{}", uuid::Uuid::new_v4().simple());
    transaction.execute(
        "INSERT INTO wc_task_budgets (
            budget_id, scope_kind, scope_id, attempt_id, max_concurrent_workers,
            max_wall_time_secs, max_tool_calls, max_artifact_bytes, max_tokens_total,
            max_cost_usd_micros, soft_warn_pct, exhaustion_action, status,
            used_concurrent_workers, used_wall_time_secs, used_tool_calls,
            used_artifact_bytes, used_tokens_total, used_cost_usd_micros, currency,
            active_reservations_json, created_at_unix_ms, updated_at_unix_ms
         ) VALUES (
            ?1, 'task', ?2, NULL, 1, NULL, NULL, NULL, NULL, NULL, ?3, 'await_approval',
            'active', 0, 0, 0, 0, 0, 0, 'USD', '[]', ?4, ?4
         )",
        params![budget_id, task_id, DEFAULT_BUDGET_SOFT_WARN_PCT, now],
    )?;
    Ok(budget_id)
}

pub(crate) fn apply_budget_topup_in_tx(
    transaction: &Transaction<'_>,
    approval_id: &str,
    binding: &BudgetTopupOriginBinding,
    now: i64,
) -> anyhow::Result<TaskBudgetRecord> {
    if binding.cap_delta == 0 {
        anyhow::bail!("budget_topup_invalid_delta");
    }
    if binding.expected_status != BudgetStatus::Exhausted {
        anyhow::bail!("budget_topup_expected_status_invalid");
    }
    let current = load_budget(transaction, &binding.budget_id)?
        .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
    if current.scope_kind != binding.scope_kind || current.scope_id != binding.scope_id {
        anyhow::bail!("budget_topup_scope_mismatch");
    }
    if let Some(attempt_id) = current.attempt_id.as_deref() {
        if attempt_id != binding.attempt_id {
            anyhow::bail!("budget_topup_attempt_mismatch");
        }
    }
    if current.status != BudgetStatus::Exhausted {
        anyhow::bail!("budget_not_exhausted");
    }
    ensure_topup_target_non_terminal(transaction, binding)?;
    let delta =
        i64::try_from(binding.cap_delta).map_err(|_| anyhow::anyhow!("budget_topup_overflow"))?;
    let dimension_exhausted =
        |cap: Option<i64>, used: i64| -> bool { matches!(cap, Some(value) if used >= value) };
    let mut selected = Vec::new();
    for (dimension, cap, used) in [
        (
            webcodex_core::control_plane::BudgetCapDimension::MaxWallTimeSecs,
            current.max_wall_time_secs,
            current.used_wall_time_secs,
        ),
        (
            webcodex_core::control_plane::BudgetCapDimension::MaxToolCalls,
            current.max_tool_calls,
            current.used_tool_calls,
        ),
        (
            webcodex_core::control_plane::BudgetCapDimension::MaxArtifactBytes,
            current.max_artifact_bytes,
            current.used_artifact_bytes,
        ),
        (
            webcodex_core::control_plane::BudgetCapDimension::MaxTokensTotal,
            current.max_tokens_total,
            current.used_tokens_total,
        ),
        (
            webcodex_core::control_plane::BudgetCapDimension::MaxCostUsdMicros,
            current.max_cost_usd_micros,
            current.used_cost_usd_micros,
        ),
    ] {
        if dimension_exhausted(cap, used) {
            selected.push(dimension);
        }
    }
    if let Some(dimension) = binding.dimension {
        if !selected.contains(&dimension) {
            anyhow::bail!("budget_not_exceeded");
        }
        selected.retain(|candidate| *candidate == dimension);
    }
    if selected.is_empty() {
        anyhow::bail!("budget_not_exceeded");
    }
    let add_delta = |dimension: webcodex_core::control_plane::BudgetCapDimension,
                     cap: Option<i64>|
     -> anyhow::Result<Option<i64>> {
        if !selected.contains(&dimension) {
            return Ok(cap);
        }
        let Some(value) = cap else {
            anyhow::bail!("budget_not_exceeded");
        };
        value
            .checked_add(delta)
            .map(Some)
            .ok_or_else(|| anyhow::anyhow!("budget_topup_overflow"))
    };
    use webcodex_core::control_plane::BudgetCapDimension as Dim;
    let max_wall_time_secs = add_delta(Dim::MaxWallTimeSecs, current.max_wall_time_secs)?;
    let max_tool_calls = add_delta(Dim::MaxToolCalls, current.max_tool_calls)?;
    let max_artifact_bytes = add_delta(Dim::MaxArtifactBytes, current.max_artifact_bytes)?;
    let max_tokens_total = add_delta(Dim::MaxTokensTotal, current.max_tokens_total)?;
    let max_cost_usd_micros = add_delta(Dim::MaxCostUsdMicros, current.max_cost_usd_micros)?;
    let mut warned = false;
    for (cap, used) in [
        (max_wall_time_secs, current.used_wall_time_secs),
        (max_tool_calls, current.used_tool_calls),
        (max_artifact_bytes, current.used_artifact_bytes),
        (max_tokens_total, current.used_tokens_total),
        (max_cost_usd_micros, current.used_cost_usd_micros),
    ] {
        if let Some(cap) = cap {
            if used >= cap {
                anyhow::bail!("budget_topup_insufficient");
            }
            if (used as i128) * 100 >= (cap as i128) * (current.soft_warn_pct as i128) {
                warned = true;
            }
        }
    }
    let next_status = if warned {
        BudgetStatus::Warned
    } else {
        BudgetStatus::Active
    };
    transaction.execute(
        "UPDATE wc_task_budgets
         SET max_wall_time_secs = ?2, max_tool_calls = ?3, max_artifact_bytes = ?4,
             max_tokens_total = ?5, max_cost_usd_micros = ?6, status = ?7,
             pending_topup_approval_id = NULL, last_topup_approval_id = ?8,
             updated_at_unix_ms = MAX(updated_at_unix_ms, ?9)
         WHERE budget_id = ?1",
        params![
            binding.budget_id,
            max_wall_time_secs,
            max_tool_calls,
            max_artifact_bytes,
            max_tokens_total,
            max_cost_usd_micros,
            next_status.as_str(),
            approval_id,
            now,
        ],
    )?;
    load_budget(transaction, &binding.budget_id)?.ok_or_else(|| anyhow::anyhow!("budget_not_found"))
}

pub(crate) fn reject_budget_topup_in_tx(
    transaction: &Transaction<'_>,
    approval_id: &str,
    binding: &BudgetTopupOriginBinding,
    now: i64,
) -> anyhow::Result<()> {
    let Some(budget) = load_budget(transaction, &binding.budget_id)? else {
        return Ok(());
    };
    if budget.status != BudgetStatus::Exhausted
        || budget.pending_topup_approval_id.as_deref() != Some(approval_id)
    {
        return Ok(());
    }
    transaction.execute(
        "UPDATE wc_task_budgets
         SET pending_topup_approval_id = CASE
                 WHEN pending_topup_approval_id = ?2 THEN NULL ELSE pending_topup_approval_id END,
             updated_at_unix_ms = MAX(updated_at_unix_ms, ?3)
         WHERE budget_id = ?1",
        params![binding.budget_id, approval_id, now],
    )?;
    if let Some(task_id) = resolve_task_for_budget_binding(transaction, binding)? {
        fail_task_for_budget_exceeded_in_tx(transaction, &task_id, now)?;
    }
    Ok(())
}

impl Database {
    pub fn create_budget(
        &self,
        input: &NewTaskBudget,
        now: i64,
    ) -> anyhow::Result<TaskBudgetRecord> {
        if input.scope_id.trim().is_empty() || input.scope_id.len() > 256 {
            anyhow::bail!("invalid_budget_scope_id");
        }
        if let Some(attempt_id) = input.attempt_id.as_deref() {
            if attempt_id.trim().is_empty() || attempt_id.len() > 256 {
                anyhow::bail!("invalid_budget_attempt_id");
            }
        }
        if input.max_concurrent_workers < 0 {
            anyhow::bail!("invalid_budget_max_concurrent_workers");
        }
        require_positive_cap(input.max_wall_time_secs, "max_wall_time_secs")?;
        require_positive_cap(input.max_tool_calls, "max_tool_calls")?;
        require_positive_cap(input.max_artifact_bytes, "max_artifact_bytes")?;
        require_positive_cap(input.max_tokens_total, "max_tokens_total")?;
        require_positive_cap(input.max_cost_usd_micros, "max_cost_usd_micros")?;
        if !(1..=100).contains(&input.soft_warn_pct) {
            anyhow::bail!("invalid_budget_soft_warn_pct");
        }
        let currency = input.currency.trim();
        if currency != "USD" {
            anyhow::bail!("budget_currency_unsupported");
        }
        if currency.is_empty() || currency.len() > 16 {
            anyhow::bail!("invalid_budget_currency");
        }
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM wc_task_budgets WHERE scope_kind = ?1 AND scope_id = ?2)",
            params![input.scope_kind.as_str(), input.scope_id],
            |row| row.get(0),
        )?;
        if exists {
            anyhow::bail!("budget_already_exists");
        }
        let budget_id = format!("{BUDGET_ID_PREFIX}{}", uuid::Uuid::new_v4().simple());
        transaction.execute(
            "INSERT INTO wc_task_budgets (
                budget_id, scope_kind, scope_id, attempt_id, max_concurrent_workers,
                max_wall_time_secs, max_tool_calls, max_artifact_bytes, max_tokens_total,
                max_cost_usd_micros, soft_warn_pct, exhaustion_action, status,
                used_concurrent_workers, used_wall_time_secs, used_tool_calls,
                used_artifact_bytes, used_tokens_total, used_cost_usd_micros, currency,
                active_reservations_json, created_at_unix_ms, updated_at_unix_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'active',
                0, 0, 0, 0, 0, 0, ?13, '[]', ?14, ?14
             )",
            params![
                budget_id,
                input.scope_kind.as_str(),
                input.scope_id,
                input.attempt_id,
                input.max_concurrent_workers,
                input.max_wall_time_secs,
                input.max_tool_calls,
                input.max_artifact_bytes,
                input.max_tokens_total,
                input.max_cost_usd_micros,
                input.soft_warn_pct,
                input.exhaustion_action.as_str(),
                currency,
                now,
            ],
        )?;
        let record = load_budget(&transaction, &budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn get_budget(&self, budget_id: &str) -> anyhow::Result<Option<TaskBudgetRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        load_budget(&conn, budget_id)
    }

    pub fn get_budget_by_scope(
        &self,
        scope_kind: BudgetScopeKind,
        scope_id: &str,
    ) -> anyhow::Result<Option<TaskBudgetRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let sql = format!(
            "SELECT {SELECT_COLUMNS} FROM wc_task_budgets
             WHERE scope_kind = ?1 AND scope_id = ?2"
        );
        Ok(conn
            .query_row(&sql, params![scope_kind.as_str(), scope_id], map_row)
            .optional()?)
    }

    pub fn reserve_budget_and_dispatch(
        &self,
        budget_id: &str,
        attempt_id: &str,
        attempt_fence: &str,
        now: i64,
    ) -> anyhow::Result<TaskBudgetRecord> {
        if attempt_id.trim().is_empty() || attempt_fence.trim().is_empty() {
            anyhow::bail!("invalid_budget_reservation_identity");
        }
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let budget = load_budget(&transaction, budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        if budget.status == BudgetStatus::Exhausted {
            anyhow::bail!("budget_exhausted");
        }
        if let Some(scoped_attempt) = budget.attempt_id.as_deref() {
            if scoped_attempt != attempt_id {
                anyhow::bail!("budget_attempt_scope_mismatch");
            }
        }
        let attempt: Option<(String, String)> = transaction
            .query_row(
                "SELECT state, attempt_fence FROM wc_agent_task_attempts WHERE attempt_id = ?1",
                [attempt_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((attempt_state, stored_fence)) = attempt else {
            anyhow::bail!("budget_attempt_not_found");
        };
        if attempt_state != "active" {
            anyhow::bail!("budget_attempt_not_active");
        }
        if stored_fence != attempt_fence {
            anyhow::bail!("budget_attempt_fence_mismatch");
        }
        let mut reservations = budget.active_reservations.clone();
        if let Some(existing) = reservations
            .iter()
            .find(|reservation| reservation.attempt_id == attempt_id)
        {
            if existing.attempt_fence != attempt_fence {
                anyhow::bail!("budget_attempt_fence_mismatch");
            }
            transaction.commit()?;
            return Ok(budget);
        }
        if reservations.len() as i64 >= budget.max_concurrent_workers {
            anyhow::bail!("budget_concurrency_limit");
        }
        reservations.push(BudgetWorkerReservation {
            attempt_id: attempt_id.to_string(),
            attempt_fence: attempt_fence.to_string(),
            reserved_at_unix_ms: now,
        });
        let serialized = serde_json::to_string(&reservations)?;
        if serialized.len() > 8192 {
            anyhow::bail!("budget_reservation_capacity_exceeded");
        }
        transaction.execute(
            "UPDATE wc_task_budgets
             SET active_reservations_json = ?2, used_concurrent_workers = ?3,
                 updated_at_unix_ms = MAX(updated_at_unix_ms, ?4)
             WHERE budget_id = ?1",
            params![budget_id, serialized, reservations.len() as i64, now],
        )?;
        let record = load_budget(&transaction, budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn release_budget_worker_reservation(
        &self,
        budget_id: &str,
        attempt_id: &str,
        attempt_fence: &str,
        now: i64,
    ) -> anyhow::Result<TaskBudgetRecord> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let budget = load_budget(&transaction, budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        let before = budget.active_reservations.len();
        let mut reservations = budget.active_reservations.clone();
        reservations.retain(|reservation| {
            !(reservation.attempt_id == attempt_id && reservation.attempt_fence == attempt_fence)
        });
        if reservations.len() != before {
            let serialized = serde_json::to_string(&reservations)?;
            transaction.execute(
                "UPDATE wc_task_budgets
                 SET active_reservations_json = ?2, used_concurrent_workers = ?3,
                     updated_at_unix_ms = MAX(updated_at_unix_ms, ?4)
                 WHERE budget_id = ?1",
                params![budget_id, serialized, reservations.len() as i64, now],
            )?;
        }
        let record = load_budget(&transaction, budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn record_tool_call_usage(
        &self,
        budget_id: &str,
        calls: u64,
        now: i64,
    ) -> anyhow::Result<TaskBudgetRecord> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let budget = load_budget(&transaction, budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        match apply_usage_update(
            &transaction,
            budget_id,
            "used_tool_calls",
            calls,
            budget.max_tool_calls,
            budget.soft_warn_pct,
            now,
        )? {
            UsageUpdateOutcome::Record(record) => {
                transaction.commit()?;
                Ok(record)
            }
            UsageUpdateOutcome::Exceeded => {
                transaction.commit()?;
                anyhow::bail!("budget_exhausted");
            }
        }
    }

    pub fn record_artifact_bytes_usage(
        &self,
        budget_id: &str,
        bytes: u64,
        now: i64,
    ) -> anyhow::Result<TaskBudgetRecord> {
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let budget = load_budget(&transaction, budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        match apply_usage_update(
            &transaction,
            budget_id,
            "used_artifact_bytes",
            bytes,
            budget.max_artifact_bytes,
            budget.soft_warn_pct,
            now,
        )? {
            UsageUpdateOutcome::Record(record) => {
                transaction.commit()?;
                Ok(record)
            }
            UsageUpdateOutcome::Exceeded => {
                transaction.commit()?;
                anyhow::bail!("budget_exhausted");
            }
        }
    }

    pub fn record_acp_run_usage_watermark(
        &self,
        budget_id: &str,
        sample: &AcpRunUsageSample<'_>,
        now: i64,
    ) -> anyhow::Result<TaskBudgetRecord> {
        if sample.run_id.trim().is_empty() || sample.run_id.len() > 256 {
            anyhow::bail!("invalid_budget_run_id");
        }
        if sample.currency != "USD" {
            anyhow::bail!("budget_currency_unsupported");
        }
        let mut conn = self.lock_connection(StoreDomain::Core);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let budget = load_budget(&transaction, budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        if budget.currency != "USD" {
            anyhow::bail!("budget_currency_unsupported");
        }
        if budget.max_tokens_total.is_some() && !sample.cumulative_token_usage_v1 {
            anyhow::bail!("budget_telemetry_unsupported");
        }
        if budget.max_tokens_total.is_some() && sample.cumulative_tokens.is_none() {
            anyhow::bail!("budget_telemetry_unsupported");
        }
        let existing: Option<(i64, i64, i64, String)> = transaction
            .query_row(
                "SELECT peak_context_tokens, cumulative_tokens, cost_usd_micros, currency
                 FROM wc_task_budget_run_watermarks WHERE budget_id = ?1 AND run_id = ?2",
                params![budget_id, sample.run_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let (existing_peak, existing_cumulative, existing_cost) = match existing {
            Some((peak, cumulative, cost, currency)) => {
                if currency != "USD" {
                    anyhow::bail!("budget_currency_unsupported");
                }
                (peak, cumulative, cost)
            }
            None => {
                let count: i64 = transaction.query_row(
                    "SELECT COUNT(*) FROM wc_task_budget_run_watermarks WHERE budget_id = ?1",
                    [budget_id],
                    |row| row.get(0),
                )?;
                if count >= 256 {
                    anyhow::bail!("budget_watermark_capacity_exceeded");
                }
                (0, 0, 0)
            }
        };
        let incoming_peak = i64::try_from(sample.peak_context_tokens)
            .map_err(|_| anyhow::anyhow!("budget_usage_overflow"))?;
        let incoming_cost = i64::try_from(sample.cost_usd_micros)
            .map_err(|_| anyhow::anyhow!("budget_usage_overflow"))?;
        let incoming_cumulative = match sample.cumulative_tokens {
            Some(tokens) => {
                Some(i64::try_from(tokens).map_err(|_| anyhow::anyhow!("budget_usage_overflow"))?)
            }
            None => None,
        };
        if budget.max_cost_usd_micros.is_some() && incoming_cost < existing_cost {
            anyhow::bail!("budget_cost_regression");
        }
        if budget.max_tokens_total.is_some() {
            if let Some(incoming_cumulative) = incoming_cumulative {
                if incoming_cumulative < existing_cumulative {
                    anyhow::bail!("budget_token_regression");
                }
            }
        }
        let peak = existing_peak.max(incoming_peak);
        let cumulative_tokens = existing_cumulative.max(incoming_cumulative.unwrap_or(0));
        let cost = existing_cost.max(incoming_cost);
        transaction.execute(
            "INSERT INTO wc_task_budget_run_watermarks (
                budget_id, run_id, peak_context_tokens, cumulative_tokens,
                cost_usd_micros, currency, updated_at_unix_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'USD', ?6)
             ON CONFLICT(budget_id, run_id) DO UPDATE SET
                 peak_context_tokens = MAX(peak_context_tokens, excluded.peak_context_tokens),
                 cumulative_tokens = MAX(cumulative_tokens, excluded.cumulative_tokens),
                 cost_usd_micros = MAX(cost_usd_micros, excluded.cost_usd_micros),
                 currency = excluded.currency,
                 updated_at_unix_ms = excluded.updated_at_unix_ms",
            params![budget_id, sample.run_id, peak, cumulative_tokens, cost, now],
        )?;
        let (sum_cost, sum_tokens): (i64, i64) = transaction.query_row(
            "SELECT COALESCE(SUM(cost_usd_micros), 0), COALESCE(SUM(cumulative_tokens), 0)
             FROM wc_task_budget_run_watermarks WHERE budget_id = ?1",
            [budget_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let mut status = exhausted_or_warned_status(
            budget.status,
            sum_cost,
            budget.max_cost_usd_micros,
            budget.soft_warn_pct,
        );
        status = exhausted_or_warned_status(
            status,
            sum_tokens,
            budget.max_tokens_total,
            budget.soft_warn_pct,
        );
        transaction.execute(
            "UPDATE wc_task_budgets
             SET used_cost_usd_micros = ?2, used_tokens_total = ?3, status = ?4,
                 updated_at_unix_ms = MAX(updated_at_unix_ms, ?5)
             WHERE budget_id = ?1",
            params![budget_id, sum_cost, sum_tokens, status.as_str(), now],
        )?;
        let record = load_budget(&transaction, budget_id)?
            .ok_or_else(|| anyhow::anyhow!("budget_not_found"))?;
        transaction.commit()?;
        Ok(record)
    }

    pub fn list_budget_run_watermarks(
        &self,
        budget_id: &str,
    ) -> anyhow::Result<Vec<BudgetRunWatermarkRecord>> {
        let conn = self.lock_connection(StoreDomain::Core);
        let mut statement = conn.prepare(
            "SELECT budget_id, run_id, peak_context_tokens, cumulative_tokens,
                    cost_usd_micros, currency, updated_at_unix_ms
             FROM wc_task_budget_run_watermarks
             WHERE budget_id = ?1 ORDER BY run_id ASC LIMIT 64",
        )?;
        let rows = statement.query_map([budget_id], |row| {
            Ok(BudgetRunWatermarkRecord {
                budget_id: row.get(0)?,
                run_id: row.get(1)?,
                peak_context_tokens: row.get(2)?,
                cumulative_tokens: row.get(3)?,
                cost_usd_micros: row.get(4)?,
                currency: row.get(5)?,
                updated_at_unix_ms: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webcodex_core::control_plane::BudgetTopupOriginBinding;

    fn new_budget() -> NewTaskBudget {
        NewTaskBudget {
            scope_kind: BudgetScopeKind::Task,
            scope_id: "wc_agent_task_budget".to_string(),
            attempt_id: None,
            max_concurrent_workers: 1,
            max_wall_time_secs: None,
            max_tool_calls: Some(2),
            max_artifact_bytes: Some(10),
            max_tokens_total: None,
            max_cost_usd_micros: Some(1_000_000),
            soft_warn_pct: 50,
            exhaustion_action: BudgetExhaustionAction::AwaitApproval,
            currency: "USD".to_string(),
        }
    }

    fn seed_task_and_attempt(db: &Database, task_id: &str, attempt_id: &str) {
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
             ) VALUES (?1, 'user', 'digest', 'task', 'instruction', 'active', ?2, 1, 1)",
            params![task_id, attempt_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_agent_task_attempts (
                attempt_id, task_id, attempt_number, assignee_agent_id, state,
                lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                created_at_unix_ms, started_at_unix_ms
             ) VALUES (?1, ?2, 1, 'agent-1', 'active', 999999, 'fence-1', 1, 1, 1)",
            params![attempt_id, task_id],
        )
        .unwrap();
    }

    #[test]
    fn budget_atomic_reservation_and_release_respect_concurrency_cap() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("budget-reserve.db")).unwrap();
        seed_task_and_attempt(&db, "wc_agent_task_budget", "attempt-1");
        let budget = db.create_budget(&new_budget(), 10).unwrap();
        assert_eq!(budget.status, BudgetStatus::Active);
        let reserved = db
            .reserve_budget_and_dispatch(&budget.budget_id, "attempt-1", "fence-1", 20)
            .unwrap();
        assert_eq!(reserved.used_concurrent_workers, 1);
        assert_eq!(reserved.active_reservations.len(), 1);
        // Exact replay is idempotent.
        let replay = db
            .reserve_budget_and_dispatch(&budget.budget_id, "attempt-1", "fence-1", 21)
            .unwrap();
        assert_eq!(replay.used_concurrent_workers, 1);
        // Different fence for same attempt fails closed.
        let wrong_fence = db
            .reserve_budget_and_dispatch(&budget.budget_id, "attempt-1", "other-fence", 22)
            .unwrap_err()
            .to_string();
        assert!(
            wrong_fence.contains("budget_attempt_fence_mismatch"),
            "{wrong_fence}"
        );
        // Missing / non-active attempt rows fail closed before concurrency checks.
        let missing = db
            .reserve_budget_and_dispatch(&budget.budget_id, "attempt-2", "fence-2", 22)
            .unwrap_err()
            .to_string();
        assert!(missing.contains("budget_attempt_not_found"), "{missing}");
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_agent_tasks (
                    task_id, owner_principal_kind, owner_principal_digest, title, instruction,
                    state, created_at_unix_ms, updated_at_unix_ms
                 ) VALUES ('wc_agent_task_budget_other', 'user', 'digest', 'task', 'instruction',
                    'active', 1, 1)",
                [],
            )
            .unwrap();
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_agent_task_attempts (
                    attempt_id, task_id, attempt_number, assignee_agent_id, state,
                    lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                    created_at_unix_ms, started_at_unix_ms
                 ) VALUES ('attempt-2', 'wc_agent_task_budget_other', 1, 'agent-1', 'active',
                    999999, 'fence-2', 1, 1, 1)",
                [],
            )
            .unwrap();
        // Second worker fails because max_concurrent_workers == 1.
        let limit = db
            .reserve_budget_and_dispatch(&budget.budget_id, "attempt-2", "fence-2", 23)
            .unwrap_err()
            .to_string();
        assert!(limit.contains("budget_concurrency_limit"), "{limit}");
        db.release_budget_worker_reservation(&budget.budget_id, "attempt-1", "fence-1", 30)
            .unwrap();
        assert_eq!(
            db.get_budget(&budget.budget_id)
                .unwrap()
                .unwrap()
                .used_concurrent_workers,
            0
        );
    }

    #[test]
    fn budget_usage_watermark_is_monotonic_and_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("budget-usage.db")).unwrap();
        let budget = db.create_budget(&new_budget(), 10).unwrap();
        // Tool call usage reaches cap -> exhausted and further calls fail.
        let used = db.record_tool_call_usage(&budget.budget_id, 1, 11).unwrap();
        assert_eq!(used.used_tool_calls, 1);
        let used = db.record_tool_call_usage(&budget.budget_id, 1, 12).unwrap();
        assert_eq!(used.used_tool_calls, 2);
        assert_eq!(used.status, BudgetStatus::Exhausted);
        assert!(db.record_tool_call_usage(&budget.budget_id, 1, 13).is_err());

        // Fresh budget for watermark tests.
        let mut input = new_budget();
        input.scope_id = "wc_agent_task_watermark".to_string();
        input.max_tool_calls = None;
        let budget = db.create_budget(&input, 20).unwrap();
        let sample = AcpRunUsageSample {
            run_id: "run-1",
            peak_context_tokens: 100,
            cumulative_tokens: None,
            cost_usd_micros: 500_000,
            currency: "USD",
            cumulative_token_usage_v1: false,
        };
        let first = db
            .record_acp_run_usage_watermark(&budget.budget_id, &sample, 21)
            .unwrap();
        assert_eq!(first.used_cost_usd_micros, 500_000);
        assert_eq!(first.status, BudgetStatus::Warned);
        // Lower value on same run does not regress or double-count.
        let mut lower = sample.clone();
        lower.cost_usd_micros = 300_000;
        let regression = db
            .record_acp_run_usage_watermark(&budget.budget_id, &lower, 22)
            .unwrap_err()
            .to_string();
        assert!(
            regression.contains("budget_cost_regression"),
            "{regression}"
        );
        // Higher value updates the watermark once.
        let mut higher = sample.clone();
        higher.cost_usd_micros = 600_000;
        higher.peak_context_tokens = 250;
        let second = db
            .record_acp_run_usage_watermark(&budget.budget_id, &higher, 23)
            .unwrap();
        assert_eq!(second.used_cost_usd_micros, 600_000);
        let watermarks = db.list_budget_run_watermarks(&budget.budget_id).unwrap();
        assert_eq!(watermarks.len(), 1);
        assert_eq!(watermarks[0].peak_context_tokens, 250);
        assert_eq!(watermarks[0].cost_usd_micros, 600_000);
        // A second run sums once per immutable run_id across retries.
        let mut second_run = sample.clone();
        second_run.run_id = "run-2";
        second_run.cost_usd_micros = 400_000;
        let third = db
            .record_acp_run_usage_watermark(&budget.budget_id, &second_run, 24)
            .unwrap();
        assert_eq!(third.used_cost_usd_micros, 1_000_000);
        assert_eq!(third.status, BudgetStatus::Exhausted);

        // Non-USD currency is rejected fail-closed.
        let mut input = new_budget();
        input.scope_id = "wc_agent_task_currency".to_string();
        input.max_tokens_total = Some(1000);
        let token_budget = db.create_budget(&input, 30).unwrap();
        let mut non_usd = sample.clone();
        non_usd.currency = "EUR";
        let err = db
            .record_acp_run_usage_watermark(&token_budget.budget_id, &non_usd, 31)
            .unwrap_err()
            .to_string();
        assert!(err.contains("budget_currency_unsupported"), "{err}");

        // max_tokens_total without cumulative_token_usage_v1 fails closed.
        let mut usd = sample.clone();
        usd.currency = "USD";
        let err = db
            .record_acp_run_usage_watermark(&token_budget.budget_id, &usd, 32)
            .unwrap_err()
            .to_string();
        assert!(err.contains("budget_telemetry_unsupported"), "{err}");
        let mut with_telemetry = usd.clone();
        with_telemetry.cumulative_token_usage_v1 = true;
        with_telemetry.cumulative_tokens = Some(600);
        let token_record = db
            .record_acp_run_usage_watermark(&token_budget.budget_id, &with_telemetry, 33)
            .unwrap();
        assert_eq!(token_record.used_tokens_total, 600);
    }

    #[test]
    fn budget_topup_approve_increments_caps_and_reject_fails_task() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("budget-topup.db")).unwrap();
        seed_task_and_attempt(&db, "wc_agent_task_budget", "attempt-1");
        let mut input = new_budget();
        input.max_tool_calls = Some(1);
        let budget = db.create_budget(&input, 10).unwrap();
        db.record_tool_call_usage(&budget.budget_id, 1, 11).unwrap();
        assert_eq!(
            db.get_budget(&budget.budget_id).unwrap().unwrap().status,
            BudgetStatus::Exhausted
        );
        let binding = BudgetTopupOriginBinding {
            budget_id: budget.budget_id.clone(),
            scope_kind: BudgetScopeKind::Task,
            scope_id: "wc_agent_task_budget".to_string(),
            attempt_id: "attempt-1".to_string(),
            cap_delta: 5,
            expected_status: BudgetStatus::Exhausted,
            dimension: None,
        };
        let mut conn = db.conn_for_tests();
        let transaction = conn.transaction().unwrap();
        let approved =
            apply_budget_topup_in_tx(&transaction, "wc_appr_12345678", &binding, 20).unwrap();
        assert_eq!(approved.status, BudgetStatus::Active);
        assert_eq!(approved.max_tool_calls, Some(6));
        assert_eq!(approved.max_artifact_bytes, Some(10));
        assert_eq!(
            approved.last_topup_approval_id.as_deref(),
            Some("wc_appr_12345678")
        );
        apply_budget_topup_in_tx(&transaction, "wc_appr_12345678", &binding, 21).unwrap_err();
        transaction.commit().unwrap();
        drop(conn);

        // Exhaust again then reject a top-up: task fails with budget_exceeded.
        db.record_tool_call_usage(&budget.budget_id, 5, 30).unwrap();
        let mut conn = db.conn_for_tests();
        conn.execute(
            "UPDATE wc_task_budgets SET pending_topup_approval_id = 'wc_appr_87654321'
             WHERE budget_id = ?1",
            params![budget.budget_id],
        )
        .unwrap();
        let transaction = conn.transaction().unwrap();
        reject_budget_topup_in_tx(&transaction, "wc_appr_87654321", &binding, 31).unwrap();
        transaction.commit().unwrap();
        let (state, failure_class): (String, Option<String>) = conn
            .query_row(
                "SELECT state, failure_class FROM wc_agent_tasks WHERE task_id = 'wc_agent_task_budget'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        drop(conn);
        assert_eq!(state, "failed");
        assert_eq!(failure_class.as_deref(), Some("budget_exceeded"));
    }

    #[test]
    fn budget_topup_dimensions_sufficient_caps_and_pre_attempt_reject_cancels() {
        use webcodex_core::control_plane::BudgetCapDimension;
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("budget-topup-dims.db")).unwrap();
        let conn = db.conn_for_tests();
        for task_id in ["wc_agent_task_ready", "wc_agent_task_two"] {
            conn.execute(
                "INSERT INTO wc_agent_tasks (
                    task_id, owner_principal_kind, owner_principal_digest, title, instruction,
                    state, created_at_unix_ms, updated_at_unix_ms
                 ) VALUES (?1, 'user', 'digest', 'task', 'instruction', 'ready', 1, 1)",
                params![task_id],
            )
            .unwrap();
        }
        // Pre-attempt ready task reject cancels cleanly with no terminal attempt.
        conn.execute(
            "INSERT INTO wc_goals (
                goal_id, owner_principal_kind, owner_principal_digest, title, objective,
                lifecycle, revision, created_at_unix_ms, updated_at_unix_ms
             ) VALUES ('wc_goal_ready', 'user', 'digest', 'goal', 'objective', 'active', 1, 1, 1)",
            [],
        )
        .unwrap();
        drop(conn);
        let mut input = new_budget();
        input.scope_id = "wc_agent_task_ready".to_string();
        input.max_tool_calls = Some(1);
        input.max_artifact_bytes = None;
        input.max_cost_usd_micros = None;
        let ready_budget = db.create_budget(&input, 10).unwrap();
        db.record_tool_call_usage(&ready_budget.budget_id, 1, 11)
            .unwrap();
        db.conn_for_tests()
            .execute(
                "UPDATE wc_task_budgets SET pending_topup_approval_id = 'wc_appr_ready'
                 WHERE budget_id = ?1",
                params![ready_budget.budget_id],
            )
            .unwrap();
        let ready_binding = BudgetTopupOriginBinding {
            budget_id: ready_budget.budget_id.clone(),
            scope_kind: BudgetScopeKind::Task,
            scope_id: "wc_agent_task_ready".to_string(),
            attempt_id: String::new(),
            cap_delta: 2,
            expected_status: BudgetStatus::Exhausted,
            dimension: Some(BudgetCapDimension::MaxToolCalls),
        };
        let mut conn = db.conn_for_tests();
        let transaction = conn.transaction().unwrap();
        reject_budget_topup_in_tx(&transaction, "wc_appr_ready", &ready_binding, 12).unwrap();
        transaction.commit().unwrap();
        let (state, attempt_id, failure_class, terminal_at): (
            String,
            Option<String>,
            Option<String>,
            Option<i64>,
        ) = conn
            .query_row(
                "SELECT state, terminal_attempt_id, failure_class, terminal_at_unix_ms
                 FROM wc_agent_tasks WHERE task_id = 'wc_agent_task_ready'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(state, "cancelled");
        assert_eq!(attempt_id, None);
        assert_eq!(failure_class.as_deref(), Some("budget_exceeded"));
        assert_eq!(terminal_at, Some(12));
        drop(conn);

        // Two exhausted dimensions: targeting one leaves the other violated ->
        // insufficient; untargeted topup increments both selected dimensions.
        let mut two = new_budget();
        two.scope_id = "wc_agent_task_two".to_string();
        two.max_tool_calls = Some(1);
        two.max_artifact_bytes = Some(1);
        two.max_cost_usd_micros = None;
        let two_budget = db.create_budget(&two, 20).unwrap();
        db.record_tool_call_usage(&two_budget.budget_id, 1, 21)
            .unwrap();
        db.conn_for_tests()
            .execute(
                "UPDATE wc_task_budgets SET used_artifact_bytes = 1 WHERE budget_id = ?1",
                params![two_budget.budget_id],
            )
            .unwrap();
        let targeted = BudgetTopupOriginBinding {
            budget_id: two_budget.budget_id.clone(),
            scope_kind: BudgetScopeKind::Task,
            scope_id: "wc_agent_task_two".to_string(),
            attempt_id: String::new(),
            cap_delta: 1,
            expected_status: BudgetStatus::Exhausted,
            dimension: Some(BudgetCapDimension::MaxToolCalls),
        };
        let mut conn = db.conn_for_tests();
        let transaction = conn.transaction().unwrap();
        let err = apply_budget_topup_in_tx(&transaction, "wc_appr_dim", &targeted, 22)
            .unwrap_err()
            .to_string();
        assert!(err.contains("budget_topup_insufficient"), "{err}");
        transaction.rollback().unwrap();
        let both = BudgetTopupOriginBinding {
            dimension: None,
            ..targeted.clone()
        };
        let transaction = conn.transaction().unwrap();
        let updated = apply_budget_topup_in_tx(&transaction, "wc_appr_dim", &both, 23).unwrap();
        transaction.commit().unwrap();
        assert_eq!(updated.max_tool_calls, Some(2));
        assert_eq!(updated.max_artifact_bytes, Some(2));
        assert_eq!(updated.status, BudgetStatus::Warned);
    }

    #[test]
    fn exhausted_budget_still_persists_watermarks_and_caps_distinct_runs() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("budget-watermark-exhausted.db")).unwrap();
        let mut input = new_budget();
        input.max_tool_calls = Some(1);
        input.max_artifact_bytes = None;
        input.max_cost_usd_micros = Some(100);
        input.max_tokens_total = Some(100);
        let budget = db.create_budget(&input, 10).unwrap();
        db.record_tool_call_usage(&budget.budget_id, 1, 11).unwrap();
        assert_eq!(
            db.get_budget(&budget.budget_id).unwrap().unwrap().status,
            BudgetStatus::Exhausted
        );
        let sample = AcpRunUsageSample {
            run_id: "run-1",
            peak_context_tokens: 40,
            cumulative_tokens: Some(60),
            cost_usd_micros: 70,
            currency: "USD",
            cumulative_token_usage_v1: true,
        };
        let recorded = db
            .record_acp_run_usage_watermark(&budget.budget_id, &sample, 12)
            .unwrap();
        assert_eq!(recorded.status, BudgetStatus::Exhausted);
        assert_eq!(recorded.used_cost_usd_micros, 70);
        assert_eq!(recorded.used_tokens_total, 60);
        assert_eq!(
            db.list_budget_run_watermarks(&budget.budget_id)
                .unwrap()
                .len(),
            1
        );
        // Monotonic high-water update is not double counted.
        let sample2 = AcpRunUsageSample {
            run_id: "run-1",
            peak_context_tokens: 45,
            cumulative_tokens: Some(80),
            cost_usd_micros: 90,
            currency: "USD",
            cumulative_token_usage_v1: true,
        };
        let recorded = db
            .record_acp_run_usage_watermark(&budget.budget_id, &sample2, 13)
            .unwrap();
        assert_eq!(recorded.used_cost_usd_micros, 90);
        assert_eq!(recorded.used_tokens_total, 80);

        // 256 distinct run watermarks are allowed; the 257th fails closed.
        let conn = db.conn_for_tests();
        for index in 1..256 {
            conn.execute(
                "INSERT INTO wc_task_budget_run_watermarks (
                    budget_id, run_id, peak_context_tokens, cumulative_tokens,
                    cost_usd_micros, currency, updated_at_unix_ms
                 ) VALUES (?1, ?2, 1, 1, 1, 'USD', 1)",
                params![budget.budget_id, format!("run-fill-{index:03}")],
            )
            .unwrap();
        }
        drop(conn);
        let overflow_sample = AcpRunUsageSample {
            run_id: "run-257",
            peak_context_tokens: 1,
            cumulative_tokens: Some(1),
            cost_usd_micros: 1,
            currency: "USD",
            cumulative_token_usage_v1: true,
        };
        let err = db
            .record_acp_run_usage_watermark(&budget.budget_id, &overflow_sample, 14)
            .unwrap_err()
            .to_string();
        assert!(err.contains("budget_watermark_capacity_exceeded"), "{err}");
    }
}
