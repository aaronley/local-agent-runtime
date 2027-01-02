//! Principal-scoped, strictly read-only Control-Plane REST projections for
//! the hosted Runtime Console. Every payload is scrubbed by DataEgressGate.

use salvo::prelude::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use webcodex_core::control_plane::{BudgetScopeKind, ControlPlanSpec, WorktreeLeaseState};

use webcodex_store::{
    AgentTaskAttemptState, ControlPlanRecord, ControlPlaneTaskSnapshot, TaskBudgetRecord,
    TaskDependencyRecord, TaskWorktreeLeaseRecord, VerificationEvidenceRecord,
};

use super::{prepared_read, require_communication_read, ConsoleResult, RuntimeConsoleError};
use crate::control_plane::state_projection::{project_plan_state, project_task_state};
use crate::control_plane::unix_ms_now;
use crate::tool_runtime::{console_communication_principal, ToolRuntime};

const DEFAULT_LIMIT: usize = 20;
const MAX_LIMIT: usize = 50;
const MAX_TRANSITIONS: usize = 128;
const MAX_GOAL_TASKS: usize = 200;
const MAX_EVIDENCE: usize = 64;
const MAX_LEASES: usize = 64;
const MAX_OFFSET: usize = 1_000_000;

type StoreResult<T> = Result<T, RuntimeConsoleError>;

fn principal_for(
    auth: &crate::auth::AuthContext,
) -> StoreResult<webcodex_store::CommunicationPrincipal> {
    console_communication_principal(auth).map_err(|_| RuntimeConsoleError::Request {
        status: 403,
        message: "Communication read access required",
    })
}

fn database_for(runtime: &ToolRuntime) -> StoreResult<std::sync::Arc<crate::Database>> {
    runtime
        .console_database()
        .ok_or(RuntimeConsoleError::PersistenceUncertain)
}

fn scrub_value(runtime: &ToolRuntime, value: Value) -> StoreResult<Value> {
    let mut text = serde_json::to_string(&value).map_err(|_| RuntimeConsoleError::Internal)?;
    runtime
        .scrub_console_outbound_text(&mut text)
        .map_err(|_| RuntimeConsoleError::Request {
            status: 503,
            message: "Data egress policy blocked runtime console response",
        })?;
    serde_json::from_str(&text).map_err(|_| RuntimeConsoleError::Internal)
}

fn parse_limit(req: &Request) -> StoreResult<usize> {
    match req.query::<usize>("limit") {
        None => Ok(DEFAULT_LIMIT),
        Some(0) => Err(RuntimeConsoleError::Invalid),
        Some(limit) => Ok(limit.min(MAX_LIMIT)),
    }
}

fn parse_offset(req: &Request) -> StoreResult<usize> {
    if let Some(cursor) = req.query::<String>("cursor") {
        return cursor
            .parse::<usize>()
            .map(|offset| offset.min(MAX_OFFSET))
            .map_err(|_| RuntimeConsoleError::Invalid);
    }
    Ok(req.query::<usize>("offset").unwrap_or(0).min(MAX_OFFSET))
}

fn required_param(req: &Request, name: &str) -> StoreResult<String> {
    let value = req
        .param::<String>(name)
        .ok_or(RuntimeConsoleError::NotFound)?;
    let value = value.trim();
    if value.is_empty() || value.len() > 256 || value.contains('/') {
        return Err(RuntimeConsoleError::NotFound);
    }
    Ok(value.to_string())
}

fn store_error() -> RuntimeConsoleError {
    RuntimeConsoleError::PersistenceUncertain
}

fn map_goal_error(error: webcodex_store::GoalStoreError) -> RuntimeConsoleError {
    if error.code().contains("not_found") || error.code().starts_with("invalid_") {
        RuntimeConsoleError::NotFound
    } else {
        RuntimeConsoleError::PersistenceUncertain
    }
}

fn map_task_error(error: webcodex_store::CommunicationStoreError) -> RuntimeConsoleError {
    if error.code().contains("not_found") || error.code().starts_with("invalid_") {
        RuntimeConsoleError::NotFound
    } else {
        RuntimeConsoleError::PersistenceUncertain
    }
}

fn evidence_summary(record: &VerificationEvidenceRecord) -> Value {
    let mut value = serde_json::to_value(record).unwrap_or_else(|_| json!({}));
    if let Some(object) = value.as_object_mut() {
        for field in [
            "pre_snapshot_json",
            "post_snapshot_json",
            "live_snapshot_json",
            "validation_summary_json",
            "pre_head_sha_full",
        ] {
            object.remove(field);
        }
    }
    value
}

fn lease_is_live(state: WorktreeLeaseState) -> bool {
    matches!(
        state,
        WorktreeLeaseState::Provisioning
            | WorktreeLeaseState::Active
            | WorktreeLeaseState::VerifyingQuiesced
            | WorktreeLeaseState::Integrating
    )
}

fn lease_summary(record: &TaskWorktreeLeaseRecord) -> Value {
    let mut value = serde_json::to_value(record).unwrap_or_else(|_| json!({}));
    if let Some(object) = value.as_object_mut() {
        object.insert("live".to_string(), json!(lease_is_live(record.state)));
    }
    value
}

fn budget_summary(db: &crate::Database, budget: &TaskBudgetRecord) -> StoreResult<Value> {
    let watermarks = db
        .list_budget_run_watermarks(&budget.budget_id)
        .map_err(|_| store_error())?;
    let mut value = serde_json::to_value(budget).map_err(|_| RuntimeConsoleError::Internal)?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "active_reservation_count".to_string(),
            json!(budget.active_reservations.len()),
        );
        object.insert(
            "run_watermarks".to_string(),
            serde_json::to_value(&watermarks).map_err(|_| RuntimeConsoleError::Internal)?,
        );
    }
    Ok(value)
}

fn budget_for_task(
    db: &crate::Database,
    principal: &webcodex_store::CommunicationPrincipal,
    task_id: &str,
    attempt_ids: &[String],
) -> StoreResult<Vec<Value>> {
    let mut budgets = Vec::new();
    if let Some(budget) = db
        .get_budget_by_scope(BudgetScopeKind::Task, task_id)
        .map_err(|_| store_error())?
    {
        let accessible = db
            .control_plane_budget_accessible_for_principal(&budget.budget_id, principal)
            .map_err(|_| store_error())?;
        if accessible {
            budgets.push(budget_summary(db, &budget)?);
        }
    }
    for attempt_id in attempt_ids {
        if let Some(budget) = db
            .get_budget_by_scope(BudgetScopeKind::Attempt, attempt_id)
            .map_err(|_| store_error())?
        {
            let accessible = db
                .control_plane_budget_accessible_for_principal(&budget.budget_id, principal)
                .map_err(|_| store_error())?;
            if accessible {
                budgets.push(budget_summary(db, &budget)?);
            }
        }
    }
    Ok(budgets)
}

fn watermark_rows(budgets: &[Value]) -> Vec<Value> {
    let mut rows = Vec::new();
    for budget in budgets {
        if let Some(watermarks) = budget.get("run_watermarks").and_then(Value::as_array) {
            rows.extend(watermarks.iter().cloned());
        }
    }
    rows
}

fn transition_rows(db: &crate::Database, task_id: &str, limit: usize) -> StoreResult<Vec<Value>> {
    let transitions = db
        .list_control_transitions(task_id, limit)
        .map_err(|_| store_error())?;
    transitions
        .iter()
        .map(|transition| {
            serde_json::to_value(transition).map_err(|_| RuntimeConsoleError::Internal)
        })
        .collect()
}

fn projected_task(
    db: &crate::Database,
    task_id: &str,
    now_unix_ms: i64,
) -> StoreResult<(Option<ControlPlaneTaskSnapshot>, Option<&'static str>)> {
    let snapshot = db
        .load_control_plane_task_snapshot(task_id, now_unix_ms)
        .map_err(|_| store_error())?;
    let projected = snapshot
        .as_ref()
        .map(|snapshot| project_task_state(snapshot, now_unix_ms).as_str());
    Ok((snapshot, projected))
}

fn plan_payload(
    record: &ControlPlanRecord,
    projected: Option<&'static str>,
) -> StoreResult<(Value, ControlPlanSpec)> {
    let spec: ControlPlanSpec =
        serde_json::from_str(&record.plan_spec_json).map_err(|_| store_error())?;
    let project_bindings: Value =
        serde_json::from_str(&record.project_bindings_json).map_err(|_| store_error())?;
    let spec_value = serde_json::to_value(&spec).map_err(|_| RuntimeConsoleError::Internal)?;
    let value = json!({
        "plan_id": record.plan_id,
        "goal_id": record.goal_id,
        "goal_revision": record.goal_revision,
        "approval_status": record.approval_status.as_str(),
        "plan_spec_sha256": record.plan_spec_sha256,
        "project_bindings": project_bindings,
        "pending_approval_id": record.pending_approval_id,
        "created_at_unix_ms": record.created_at_unix_ms,
        "updated_at_unix_ms": record.updated_at_unix_ms,
        "approved_at_unix_ms": record.approved_at_unix_ms,
        "superseded_at_unix_ms": record.superseded_at_unix_ms,
        "cancelled_at_unix_ms": record.cancelled_at_unix_ms,
        "projected_state": projected,
        "spec": spec_value,
    });
    Ok((value, spec))
}

fn dependency_rows(db: &crate::Database, task_id: &str) -> StoreResult<Vec<TaskDependencyRecord>> {
    db.list_task_dependencies(task_id, 64)
        .map_err(|_| store_error())
}

#[handler]
pub(crate) async fn overview(req: &mut Request, depot: &mut Depot) -> ConsoleResult {
    let (runtime, auth) = prepared_read(req, depot).await?;
    require_communication_read(&auth)?;
    let principal = principal_for(&auth)?;
    let db = database_for(&runtime)?;
    let limit = parse_limit(req)?;
    let offset = parse_offset(req)?;
    let now = unix_ms_now();

    let mut rows = db
        .list_control_plane_status_for_principal_page(&principal, limit + 1, offset, now)
        .map_err(|_| store_error())?;
    let has_more = rows.len() > limit;
    rows.truncate(limit);

    let mut pending_approval_count = 0usize;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let projected = match row.resource_kind.as_str() {
            "task" => {
                let (snapshot, projected) = projected_task(&db, &row.resource_id, now)?;
                if let Some(snapshot) = snapshot {
                    pending_approval_count += snapshot.pending_approval_count.max(0) as usize;
                }
                projected
            }
            _ => {
                let snapshot = db
                    .load_control_plane_plan_snapshot(&row.resource_id)
                    .map_err(|_| store_error())?;
                if let Some(snapshot) = &snapshot {
                    if snapshot.pending_approval {
                        pending_approval_count += 1;
                    }
                }
                snapshot
                    .as_ref()
                    .map(|snapshot| project_plan_state(snapshot).as_str())
            }
        };
        items.push(json!({
            "resource_kind": row.resource_kind,
            "resource_id": row.resource_id,
            "goal_id": row.goal_id,
            "task_state": row.task_state,
            "plan_status": row.plan_status,
            "projected_state": projected,
            "updated_at_unix_ms": row.updated_at_unix_ms,
        }));
    }

    let leases = db
        .list_live_worktree_leases_for_principal(&principal, MAX_LEASES)
        .map_err(|_| store_error())?;
    let active_worktree_leases: Vec<Value> = leases.iter().map(lease_summary).collect();

    let status_rows = db
        .list_control_plane_status_for_principal(&principal, MAX_LIMIT, now)
        .map_err(|_| store_error())?;
    let mut all_budgets = Vec::new();
    for row in status_rows.iter().filter(|row| row.resource_kind == "task") {
        let attempts = db
            .list_agent_task_attempts(&principal, &row.resource_id, 8)
            .map_err(map_task_error)?;
        let attempt_ids: Vec<String> = attempts
            .iter()
            .map(|attempt| attempt.attempt_id.clone())
            .collect();
        all_budgets.extend(budget_for_task(
            &db,
            &principal,
            &row.resource_id,
            &attempt_ids,
        )?);
    }
    let watermarks = watermark_rows(&all_budgets);

    let payload = json!({
        "principal_scoped": true,
        "read_only": true,
        "items": items,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "returned": rows.len(),
            "has_more": has_more,
            "next_cursor": (offset + limit).to_string(),
        },
        "summary": {
            "returned_items": rows.len(),
            "pending_approval_count": pending_approval_count,
            "active_worktree_lease_count": active_worktree_leases.len(),
            "budget_count": all_budgets.len(),
            "generated_at_unix_ms": now,
        },
        "active_worktree_leases": active_worktree_leases,
        "budget_watermarks": watermarks,
    });
    Ok(Json(scrub_value(&runtime, payload)?))
}

#[handler]
pub(crate) async fn goal(req: &mut Request, depot: &mut Depot) -> ConsoleResult {
    let (runtime, auth) = prepared_read(req, depot).await?;
    require_communication_read(&auth)?;
    let principal = principal_for(&auth)?;
    let db = database_for(&runtime)?;
    let goal_id = required_param(req, "goal_id")?;
    let now = unix_ms_now();

    let goal_detail = db.read_goal(&principal, &goal_id).map_err(map_goal_error)?;
    let goal_value =
        serde_json::to_value(&goal_detail).map_err(|_| RuntimeConsoleError::Internal)?;

    let plan_records = db
        .list_control_plans_for_goal(&goal_id, 64)
        .map_err(|_| store_error())?;
    let mut plans = Vec::new();
    let mut plan_entries: Vec<(ControlPlanRecord, ControlPlanSpec, Option<&'static str>)> =
        Vec::new();
    let mut pending_approval_count = 0usize;
    for record in plan_records {
        if record.owner_principal_kind != principal.kind
            || record.owner_principal_digest != principal.digest
        {
            continue;
        }
        let snapshot = db
            .load_control_plane_plan_snapshot(&record.plan_id)
            .map_err(|_| store_error())?;
        let projected = snapshot
            .as_ref()
            .map(|snapshot| project_plan_state(snapshot).as_str());
        if snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.pending_approval)
        {
            pending_approval_count += 1;
        }
        let (payload, spec) = plan_payload(&record, projected)?;
        plans.push(payload);
        plan_entries.push((record, spec, projected));
    }

    let task_ids = db
        .list_control_plane_task_ids_for_goal(&goal_id, &principal, MAX_GOAL_TASKS)
        .map_err(|_| store_error())?;
    let task_set: BTreeSet<String> = task_ids.iter().cloned().collect();
    let mut nodes = Vec::new();
    let mut edges: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut transitions = Vec::new();
    let mut all_budgets = Vec::new();
    let mut all_leases = Vec::new();
    let mut evidence_rows = Vec::new();
    let mut step_node_ids: BTreeMap<(String, String), String> = BTreeMap::new();

    for task_id in &task_ids {
        let (snapshot, projected) = projected_task(&db, task_id, now)?;
        let task_pending = snapshot
            .as_ref()
            .map(|snapshot| snapshot.pending_approval_count.max(0) as usize)
            .unwrap_or(0);
        pending_approval_count += task_pending;
        let detail = db
            .read_agent_task(&principal, task_id)
            .map_err(map_task_error)?;
        let dependencies = dependency_rows(&db, task_id)?;
        let depends_on: Vec<String> = dependencies
            .iter()
            .map(|dependency| dependency.depends_on_task_id.clone())
            .collect();
        for dependency in &dependencies {
            if task_set.contains(&dependency.depends_on_task_id) {
                edges.insert((
                    dependency.depends_on_task_id.clone(),
                    task_id.clone(),
                    dependency.dependency_kind.as_str().to_string(),
                ));
            }
        }
        let attempts = db
            .list_agent_task_attempts(&principal, task_id, 64)
            .map_err(map_task_error)?;
        let leases = db
            .list_worktree_leases_for_task(task_id, MAX_LEASES)
            .map_err(|_| store_error())?;
        let leases_json: Vec<Value> = leases.iter().map(lease_summary).collect();
        let evidence = db
            .list_verification_evidence_for_task(task_id, MAX_EVIDENCE)
            .map_err(|_| store_error())?;
        let evidence_json: Vec<Value> = evidence.iter().map(evidence_summary).collect();
        if let Some(latest) = evidence_json.last() {
            let mut latest_row = latest.clone();
            if let Some(object) = latest_row.as_object_mut() {
                object.insert("task_id".to_string(), json!(task_id));
            }
            evidence_rows.push(latest_row);
        }
        let attempt_ids: Vec<String> = attempts
            .iter()
            .map(|attempt| attempt.attempt_id.clone())
            .collect();
        all_budgets.extend(budget_for_task(&db, &principal, task_id, &attempt_ids)?);
        all_leases.extend(leases_json.clone());
        transitions.extend(transition_rows(&db, task_id, MAX_TRANSITIONS)?);
        let plan_id = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.plan_id.clone());
        let goal_step_id = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.goal_step_id.clone());
        if let (Some(plan_id), Some(goal_step_id)) = (&plan_id, &goal_step_id) {
            step_node_ids.insert((plan_id.clone(), goal_step_id.clone()), task_id.clone());
        }
        nodes.push(json!({
            "node_id": task_id,
            "task_id": task_id,
            "kind": "task",
            "plan_id": plan_id,
            "goal_step_id": goal_step_id,
            "projected_state": projected,
            "title": detail.summary.title,
            "assignee_agent_id": detail.summary.assignee_agent_id,
            "task_state": detail.summary.state,
            "stored_control_state": snapshot.as_ref().map(|snapshot| snapshot.state.clone()),
            "pending_approval_count": task_pending,
            "latest_attempt": attempts.first(),
            "attempts": attempts,
            "depends_on": depends_on,
            "leases": leases_json,
            "latest_verification_evidence": evidence_json.last(),
        }));
    }

    // Include unmaterialized plan steps so Draft/Planned DAGs remain visible.
    for (record, spec, _projected) in &plan_entries {
        for step in &spec.steps {
            let key = (record.plan_id.clone(), step.step_id.clone());
            if step_node_ids.contains_key(&key) {
                continue;
            }
            let node_id = format!("plan:{}:{}", record.plan_id, step.step_id);
            step_node_ids.insert(key.clone(), node_id.clone());
        }
    }
    for (record, spec, projected) in &plan_entries {
        for step in &spec.steps {
            let key = (record.plan_id.clone(), step.step_id.clone());
            let to = step_node_ids
                .get(&key)
                .cloned()
                .unwrap_or_else(|| format!("plan:{}:{}", record.plan_id, step.step_id));
            if !task_set.contains(&to) {
                nodes.push(json!({
                    "node_id": to,
                    "task_id": Value::Null,
                    "kind": "plan_step",
                    "plan_id": record.plan_id,
                    "goal_step_id": step.step_id,
                    "step_id": step.step_id,
                    "projected_state": projected,
                    "stored_control_state": record.approval_status.as_str(),
                    "title": step.title,
                    "assignee_agent_id": Value::Null,
                    "task_state": Value::Null,
                    "pending_approval_count": 0,
                    "latest_attempt": Value::Null,
                    "attempts": [],
                    "depends_on": step.depends_on,
                    "leases": [],
                    "latest_verification_evidence": Value::Null,
                }));
            }
            for dependency in &step.depends_on {
                let from = step_node_ids
                    .get(&(record.plan_id.clone(), dependency.clone()))
                    .cloned()
                    .unwrap_or_else(|| format!("plan:{}:{}", record.plan_id, dependency));
                edges.insert((from, to.clone(), "finish_to_start".to_string()));
            }
        }
    }

    // Goal-scoped budgets are owned by the goal principal.
    if let Some(budget) = db
        .get_budget_by_scope(BudgetScopeKind::Goal, &goal_id)
        .map_err(|_| store_error())?
    {
        let accessible = db
            .control_plane_budget_accessible_for_principal(&budget.budget_id, &principal)
            .map_err(|_| store_error())?;
        if accessible {
            all_budgets.push(budget_summary(&db, &budget)?);
        }
    }
    let watermarks = watermark_rows(&all_budgets);
    transitions.sort_by(|left, right| {
        right
            .get("created_at_unix_ms")
            .and_then(Value::as_i64)
            .cmp(&left.get("created_at_unix_ms").and_then(Value::as_i64))
    });
    transitions.truncate(100);
    let edges_json: Vec<Value> = edges
        .into_iter()
        .map(|(from, to, kind)| json!({"from": from, "to": to, "kind": kind}))
        .collect();

    let payload = json!({
        "principal_scoped": true,
        "read_only": true,
        "goal": goal_value,
        "control_plans": plans,
        "task_dag": { "nodes": nodes, "edges": edges_json },
        "worktree_leases": all_leases,
        "budget_watermarks": watermarks,
        "latest_verification_evidence": evidence_rows,
        "recent_transitions": transitions,
        "pending_approval_count": pending_approval_count,
        "generated_at_unix_ms": now,
    });
    Ok(Json(scrub_value(&runtime, payload)?))
}

#[handler]
pub(crate) async fn task(req: &mut Request, depot: &mut Depot) -> ConsoleResult {
    let (runtime, auth) = prepared_read(req, depot).await?;
    require_communication_read(&auth)?;
    let principal = principal_for(&auth)?;
    let db = database_for(&runtime)?;
    let task_id = required_param(req, "task_id")?;
    let now = unix_ms_now();

    let detail = db
        .read_agent_task(&principal, &task_id)
        .map_err(map_task_error)?;
    let (snapshot, projected) = projected_task(&db, &task_id, now)?;
    let pending_approval_count = snapshot
        .as_ref()
        .map(|snapshot| snapshot.pending_approval_count.max(0) as usize)
        .unwrap_or(0);
    let attempts = db
        .list_agent_task_attempts(&principal, &task_id, 64)
        .map_err(map_task_error)?;
    let active_attempt_count = attempts
        .iter()
        .filter(|attempt| attempt.state == AgentTaskAttemptState::Active)
        .count();
    let leases = db
        .list_worktree_leases_for_task(&task_id, MAX_LEASES)
        .map_err(|_| store_error())?;
    let live_worktree_lease_count = leases
        .iter()
        .filter(|lease| lease_is_live(lease.state))
        .count();
    let leases_json: Vec<Value> = leases.iter().map(lease_summary).collect();
    let evidence = db
        .list_verification_evidence_for_task(&task_id, MAX_EVIDENCE)
        .map_err(|_| store_error())?;
    let evidence_json: Vec<Value> = evidence.iter().map(evidence_summary).collect();
    let latest_evidence = evidence_json.last().cloned();
    let attempt_ids: Vec<String> = attempts
        .iter()
        .map(|attempt| attempt.attempt_id.clone())
        .collect();
    let budgets = budget_for_task(&db, &principal, &task_id, &attempt_ids)?;
    let watermarks = watermark_rows(&budgets);
    let transitions = transition_rows(&db, &task_id, MAX_TRANSITIONS)?;
    let task_value = serde_json::to_value(&detail).map_err(|_| RuntimeConsoleError::Internal)?;

    let payload = json!({
        "principal_scoped": true,
        "read_only": true,
        "task": task_value,
        "projected_state": projected,
        "control_state": snapshot.as_ref().map(|snapshot| snapshot.state.clone()),
        "pending_approval_count": pending_approval_count,
        "attempts": attempts,
        "active_attempt_count": active_attempt_count,
        "worktree_leases": leases_json,
        "live_worktree_lease_count": live_worktree_lease_count,
        "verification_evidence": evidence_json,
        "latest_verification_evidence": latest_evidence,
        "budgets": budgets,
        "budget_watermarks": watermarks,
        "transitions": transitions,
        "generated_at_unix_ms": now,
    });
    Ok(Json(scrub_value(&runtime, payload)?))
}
