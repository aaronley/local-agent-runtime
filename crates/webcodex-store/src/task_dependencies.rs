//! Durable task dependency DAG for materialized AgentTasks.

use crate::{Database, StoreDomain};
use rusqlite::{params, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use webcodex_core::control_plane::{TaskDependencyKind, MAX_TASK_DEPENDENCIES};

pub const MAX_TASKS_PER_GOAL: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskDependencyRecord {
    pub task_id: String,
    pub depends_on_task_id: String,
    pub dependency_kind: TaskDependencyKind,
    pub goal_id: String,
    pub created_at_unix_ms: i64,
}

const SELECT_COLUMNS: &str =
    "task_id, depends_on_task_id, dependency_kind, goal_id, created_at_unix_ms";

fn parse_kind(value: &str, index: usize) -> rusqlite::Result<TaskDependencyKind> {
    match value {
        "finish_to_start" => Ok(TaskDependencyKind::FinishToStart),
        other => Err(rusqlite::Error::FromSqlConversionFailure(
            index,
            rusqlite::types::Type::Text,
            format!("unsupported task dependency kind: {other}").into(),
        )),
    }
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TaskDependencyRecord> {
    Ok(TaskDependencyRecord {
        task_id: row.get(0)?,
        depends_on_task_id: row.get(1)?,
        dependency_kind: parse_kind(&row.get::<_, String>(2)?, 2)?,
        goal_id: row.get(3)?,
        created_at_unix_ms: row.get(4)?,
    })
}

fn task_belongs_to_goal(
    conn: &rusqlite::Connection,
    task_id: &str,
    goal_id: &str,
) -> anyhow::Result<bool> {
    let belongs = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM wc_agent_tasks t
            WHERE t.task_id = ?1 AND (
                (t.plan_id IS NOT NULL AND EXISTS(
                    SELECT 1 FROM wc_control_plans p
                    WHERE p.plan_id = t.plan_id AND p.goal_id = ?2
                ))
                OR EXISTS(
                    SELECT 1 FROM wc_goal_correlations c
                    WHERE c.goal_id = ?2 AND c.kind = 'agent_task' AND c.reference_id = t.task_id
                )
            )
        )",
        params![task_id, goal_id],
        |row| row.get(0),
    )?;
    Ok(belongs)
}

fn count_goal_tasks(conn: &rusqlite::Connection, goal_id: &str) -> anyhow::Result<i64> {
    let count = conn.query_row(
        "SELECT COUNT(*) FROM wc_agent_tasks t
         WHERE (t.plan_id IS NOT NULL AND EXISTS(
                    SELECT 1 FROM wc_control_plans p
                    WHERE p.plan_id = t.plan_id AND p.goal_id = ?1
                ))
            OR EXISTS(
                SELECT 1 FROM wc_goal_correlations c
                WHERE c.goal_id = ?1 AND c.kind = 'agent_task' AND c.reference_id = t.task_id
            )",
        [goal_id],
        |row| row.get(0),
    )?;
    Ok(count)
}

fn goal_dependency_graph(
    conn: &rusqlite::Connection,
    goal_id: &str,
) -> anyhow::Result<BTreeMap<String, Vec<String>>> {
    let mut statement = conn.prepare(
        "SELECT task_id, depends_on_task_id FROM wc_task_dependencies WHERE goal_id = ?1",
    )?;
    let rows = statement.query_map([goal_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in rows {
        let (task_id, depends_on) = row?;
        graph.entry(task_id).or_default().push(depends_on);
    }
    Ok(graph)
}

fn graph_has_cycle(graph: &BTreeMap<String, Vec<String>>) -> bool {
    fn visit(
        node: &str,
        graph: &BTreeMap<String, Vec<String>>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        if visited.contains(node) {
            return false;
        }
        if !visiting.insert(node.to_string()) {
            return true;
        }
        if let Some(neighbors) = graph.get(node) {
            for neighbor in neighbors {
                if visit(neighbor, graph, visiting, visited) {
                    return true;
                }
            }
        }
        visiting.remove(node);
        visited.insert(node.to_string());
        false
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for node in graph.keys() {
        if visit(node, graph, &mut visiting, &mut visited) {
            return true;
        }
    }
    false
}

fn load_task_dependencies(
    conn: &rusqlite::Connection,
    task_id: &str,
    limit: i64,
) -> anyhow::Result<Vec<TaskDependencyRecord>> {
    let sql = format!(
        "SELECT {SELECT_COLUMNS} FROM wc_task_dependencies
         WHERE task_id = ?1 ORDER BY depends_on_task_id ASC LIMIT ?2"
    );
    let mut statement = conn.prepare(&sql)?;
    let rows = statement.query_map(params![task_id, limit], map_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(super) fn task_goal_graph_has_no_cycle_in_tx(
    transaction: &Transaction<'_>,
    goal_id: &str,
) -> anyhow::Result<()> {
    let graph = goal_dependency_graph(transaction, goal_id)?;
    if graph_has_cycle(&graph) {
        anyhow::bail!("task_dependency_cycle");
    }
    Ok(())
}

impl Database {
    /// Adds finish-to-start dependencies for one task inside one Goal. Enforces
    /// same-Goal membership, the 16 dependency/task bound, the 64 task/Goal
    /// bound, and transactional DFS cycle detection.
    pub fn add_task_dependencies(
        &self,
        task_id: &str,
        goal_id: &str,
        depends_on_task_ids: &[String],
        now: i64,
    ) -> anyhow::Result<Vec<TaskDependencyRecord>> {
        if task_id.trim().is_empty() || task_id.len() > 256 || task_id.contains('\0') {
            anyhow::bail!("invalid_task_dependency_task_id");
        }
        if goal_id.trim().is_empty() || goal_id.len() > 256 || goal_id.contains('\0') {
            anyhow::bail!("invalid_task_dependency_goal_id");
        }
        let mut requested = BTreeSet::new();
        for dep in depends_on_task_ids {
            if dep.trim().is_empty() || dep.len() > 256 || dep.contains('\0') {
                anyhow::bail!("invalid_task_dependency_depends_on_task_id");
            }
            if dep == task_id {
                anyhow::bail!("task_dependency_self_edge");
            }
            if !requested.insert(dep.as_str()) {
                anyhow::bail!("task_dependency_duplicate");
            }
        }
        let mut conn = self.lock_connection(StoreDomain::AgentTask);
        let transaction = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !task_belongs_to_goal(&transaction, task_id, goal_id)? {
            anyhow::bail!("task_dependency_task_not_in_goal");
        }
        for dep in &requested {
            if !task_belongs_to_goal(&transaction, dep, goal_id)? {
                anyhow::bail!("task_dependency_cross_goal");
            }
        }
        if count_goal_tasks(&transaction, goal_id)? > MAX_TASKS_PER_GOAL as i64 {
            anyhow::bail!("task_dependency_goal_task_cap_exceeded");
        }
        let existing_count: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM wc_task_dependencies WHERE task_id = ?1",
            [task_id],
            |row| row.get(0),
        )?;
        let existing: BTreeSet<String> = {
            let mut statement = transaction.prepare(
                "SELECT depends_on_task_id FROM wc_task_dependencies WHERE task_id = ?1",
            )?;
            let rows = statement.query_map([task_id], |row| row.get::<_, String>(0))?;
            let mut set = BTreeSet::new();
            for row in rows {
                set.insert(row?);
            }
            set
        };
        let new_edges: Vec<&str> = requested
            .iter()
            .copied()
            .filter(|dep| !existing.contains(*dep))
            .collect();
        if existing_count as usize + new_edges.len() > MAX_TASK_DEPENDENCIES {
            anyhow::bail!("task_dependency_cap_exceeded");
        }
        for dep in new_edges {
            transaction.execute(
                "INSERT INTO wc_task_dependencies (
                    task_id, depends_on_task_id, dependency_kind, goal_id, created_at_unix_ms
                 ) VALUES (?1, ?2, 'finish_to_start', ?3, ?4)",
                params![task_id, dep, goal_id, now],
            )?;
        }
        task_goal_graph_has_no_cycle_in_tx(&transaction, goal_id)?;
        let records = load_task_dependencies(&transaction, task_id, 64)?;
        transaction.commit()?;
        Ok(records)
    }

    /// True when every dependency of `task_id` has succeeded and, when it
    /// requires verification, carries valid passing immutable evidence.
    pub fn dependencies_satisfied(&self, task_id: &str) -> anyhow::Result<bool> {
        let conn = self.lock_connection(StoreDomain::AgentTask);
        dependencies_satisfied_in_tx(&conn, task_id)
    }

    pub fn list_task_dependencies(
        &self,
        task_id: &str,
        limit: usize,
    ) -> anyhow::Result<Vec<TaskDependencyRecord>> {
        let limit = limit.clamp(1, 64) as i64;
        let conn = self.lock_connection(StoreDomain::AgentTask);
        load_task_dependencies(&conn, task_id, limit)
    }
}

pub(crate) fn dependencies_satisfied_in_tx(
    conn: &rusqlite::Connection,
    task_id: &str,
) -> anyhow::Result<bool> {
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM wc_task_dependencies WHERE task_id = ?1",
        [task_id],
        |row| row.get(0),
    )?;
    if total == 0 {
        return Ok(true);
    }
    let satisfied: i64 = conn.query_row(
        "SELECT COUNT(*) FROM wc_task_dependencies d
         JOIN wc_agent_tasks t ON t.task_id = d.depends_on_task_id
         WHERE d.task_id = ?1
           AND t.state = 'succeeded'
           AND (
               (t.verification_required = 0 AND t.require_independent_review = 0)
               OR EXISTS (
                   SELECT 1 FROM wc_task_verification_evidence e
                   WHERE e.evidence_id = t.verification_evidence_id
                     AND e.task_id = t.task_id
                     AND e.snapshot_algorithm = 'wc-verify-tree-v1'
                     AND e.pre_head_sha = e.post_head_sha
                     AND e.pre_tree_snapshot_sha256 = e.post_tree_snapshot_sha256
                     AND (e.live_head_sha IS NULL OR e.live_head_sha = e.post_head_sha)
                     AND (e.live_tree_snapshot_sha256 IS NULL OR e.live_tree_snapshot_sha256 = e.post_tree_snapshot_sha256)
                     AND (t.verification_required = 0 OR (e.verdict = 'passed' AND e.completeness = 'complete'))
                     AND (
                         t.require_independent_review = 0
                         OR (
                             e.reviewer_agent_id IS NOT NULL
                             AND e.reviewer_agent_id != t.assignee_agent_id
                             AND e.reviewer_verdict = 'approved'
                         )
                     )
               )
           )",
        [task_id],
        |row| row.get(0),
    )?;
    Ok(satisfied == total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    fn seed_goal_plan(db: &Database, goal_id: &str, plan_id: &str, task_ids: &[&str]) {
        let conn = db.conn_for_tests();
        conn.execute(
            "INSERT INTO wc_goals (
                goal_id, owner_principal_kind, owner_principal_digest, title, objective,
                lifecycle, revision, created_at_unix_ms, updated_at_unix_ms
             ) VALUES (?1, 'user', 'digest', 'goal', 'objective', 'active', 1, 1, 1)",
            params![goal_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO wc_control_plans (
                plan_id, goal_id, goal_revision, approval_status, plan_spec_json,
                plan_spec_sha256, project_bindings_json, owner_principal_kind,
                owner_principal_digest, created_at_unix_ms, updated_at_unix_ms
             ) VALUES (?1, ?2, 1, 'approved', '{}', ?3, '[]', 'user', 'digest', 1, 1)",
            params![plan_id, goal_id, "a".repeat(64)],
        )
        .unwrap();
        for task_id in task_ids {
            conn.execute(
                "INSERT INTO wc_agent_tasks (
                    task_id, owner_principal_kind, owner_principal_digest, title, instruction,
                    state, plan_id, created_at_unix_ms, updated_at_unix_ms
                 ) VALUES (?1, 'user', 'digest', 'task', 'instruction', 'ready', ?2, 1, 1)",
                params![task_id, plan_id],
            )
            .unwrap();
        }
    }

    #[test]
    fn dependency_dag_enforces_same_goal_cycle_and_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("deps.db")).unwrap();
        let tasks: Vec<String> = (1..=3).map(|i| format!("wc_agent_task_{i}")).collect();
        let task_refs: Vec<&str> = tasks.iter().map(String::as_str).collect();
        seed_goal_plan(&db, "wc_goal_a", "wc_plan_a", &task_refs);
        // A second goal with one task.
        seed_goal_plan(&db, "wc_goal_b", "wc_plan_b", &["wc_agent_task_other"]);

        let added = db
            .add_task_dependencies(&tasks[1], "wc_goal_a", &[tasks[0].clone()], 10)
            .unwrap();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].depends_on_task_id, tasks[0]);
        assert!(!db.dependencies_satisfied(&tasks[1]).unwrap());

        // Cross-goal dependency is rejected.
        let cross = db
            .add_task_dependencies(
                &tasks[2],
                "wc_goal_a",
                &["wc_agent_task_other".to_string()],
                11,
            )
            .unwrap_err()
            .to_string();
        assert!(cross.contains("task_dependency_cross_goal"), "{cross}");

        // Self edge and direct/indirect cycles are rejected without partial writes.
        assert!(db
            .add_task_dependencies(&tasks[0], "wc_goal_a", &[tasks[0].clone()], 12)
            .is_err());
        let cycle = db
            .add_task_dependencies(&tasks[0], "wc_goal_a", &[tasks[1].clone()], 13)
            .unwrap_err()
            .to_string();
        assert!(cycle.contains("task_dependency_cycle"), "{cycle}");
        assert!(db.list_task_dependencies(&tasks[0], 64).unwrap().is_empty());
        db.add_task_dependencies(&tasks[2], "wc_goal_a", &[tasks[1].clone()], 14)
            .unwrap();
        let indirect = db
            .add_task_dependencies(&tasks[0], "wc_goal_a", &[tasks[2].clone()], 15)
            .unwrap_err()
            .to_string();
        assert!(indirect.contains("task_dependency_cycle"), "{indirect}");

        // 16 deps per task cap.
        let mut many_tasks = Vec::new();
        for index in 0..18 {
            let task = format!("wc_agent_task_m{index}");
            db.conn_for_tests()
                .execute(
                    "INSERT INTO wc_agent_tasks (
                        task_id, owner_principal_kind, owner_principal_digest, title, instruction,
                        state, plan_id, created_at_unix_ms, updated_at_unix_ms
                     ) VALUES (?1, 'user', 'digest', 'task', 'instruction', 'ready', 'wc_plan_a', 1, 1)",
                    params![task],
                )
                .unwrap();
            many_tasks.push(task);
        }
        for dep in &many_tasks[..MAX_TASK_DEPENDENCIES] {
            db.add_task_dependencies(&many_tasks[17], "wc_goal_a", &[dep.clone()], 20)
                .unwrap();
        }
        let cap = db
            .add_task_dependencies(&many_tasks[17], "wc_goal_a", &[many_tasks[16].clone()], 21)
            .unwrap_err()
            .to_string();
        assert!(cap.contains("task_dependency_cap_exceeded"), "{cap}");
        assert_eq!(
            db.list_task_dependencies(&many_tasks[17], 64)
                .unwrap()
                .len(),
            MAX_TASK_DEPENDENCIES
        );
    }

    #[test]
    fn dependency_rejects_more_than_64_tasks_in_one_goal() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("deps-task-cap.db")).unwrap();
        let tasks: Vec<String> = (0..65)
            .map(|index| format!("wc_agent_task_cap{index}"))
            .collect();
        let refs: Vec<&str> = tasks.iter().map(String::as_str).collect();
        seed_goal_plan(&db, "wc_goal_cap", "wc_plan_cap", &refs);
        let error = db
            .add_task_dependencies(&tasks[1], "wc_goal_cap", &[tasks[0].clone()], 10)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("task_dependency_goal_task_cap_exceeded"),
            "{error}"
        );
        assert!(db.list_task_dependencies(&tasks[1], 64).unwrap().is_empty());
    }

    #[test]
    fn dependency_satisfied_requires_succeeded_and_verified_when_required() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("deps-verify.db")).unwrap();
        let tasks = ["wc_agent_task_a", "wc_agent_task_b"];
        seed_goal_plan(&db, "wc_goal_v", "wc_plan_v", &tasks);
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_agent_identities (
                    agent_id, owner_principal_kind, owner_principal_digest, handle,
                    display_name, description, specialty_labels_json, profile_revision,
                    created_at_unix_ms, updated_at_unix_ms, current_controller_generation
                 ) VALUES ('agent-deps', 'user', 'digest', 'agent-deps', 'agent-deps', '', '[]', 1, 1, 1, 0)",
                [],
            )
            .unwrap();
        db.conn_for_tests()
            .execute(
                "INSERT INTO wc_agent_task_attempts (
                    attempt_id, task_id, attempt_number, assignee_agent_id, state,
                    lease_expires_at_unix_ms, attempt_fence, attempt_controller_generation,
                    created_at_unix_ms, started_at_unix_ms, terminal_at_unix_ms
                 ) VALUES ('a1', ?1, 1, 'agent-deps', 'succeeded', 999999, 'f1', 1, 1, 1, 5)",
                params![tasks[0]],
            )
            .unwrap();
        db.add_task_dependencies(&tasks[1], "wc_goal_v", &[tasks[0].to_string()], 10)
            .unwrap();
        db.conn_for_tests()
            .execute(
                "UPDATE wc_agent_tasks SET state = 'succeeded', terminal_attempt_id = 'a1', terminal_at_unix_ms = 5, verification_required = 1 WHERE task_id = ?1",
                params![tasks[0]],
            )
            .unwrap();
        assert!(!db.dependencies_satisfied(&tasks[1]).unwrap());
        let evidence = crate::verification_evidence::NewVerificationEvidence {
            task_id: tasks[0].to_string(),
            attempt_id: "a1".to_string(),
            attempt_fence: "f1".to_string(),
            run_id: None,
            lease_id: None,
            runner_id: "runner".to_string(),
            snapshot_algorithm:
                webcodex_core::control_plane::VerificationSnapshotAlgorithm::WcVerifyTreeV1,
            completeness: webcodex_core::control_plane::VerificationSnapshotCompleteness::Complete,
            ignored_policy:
                webcodex_core::control_plane::VerificationIgnoredPolicy::ExcludeBuildCachesOnly,
            pre_head_sha: "a".repeat(40),
            post_head_sha: "a".repeat(40),
            live_head_sha: None,
            pre_tree_snapshot_sha256: "b".repeat(64),
            post_tree_snapshot_sha256: "b".repeat(64),
            live_tree_snapshot_sha256: None,
            pre_snapshot_json: None,
            post_snapshot_json: None,
            live_snapshot_json: None,
            diff_sha256: None,
            validation_summary_json: None,
            verdict: webcodex_core::control_plane::VerificationVerdict::Passed,
            reviewer_agent_id: None,
            reviewer_verdict: webcodex_core::control_plane::ReviewerVerdict::None,
        };
        let evidence = db.record_verification_evidence(&evidence, 20).unwrap();
        db.conn_for_tests()
            .execute(
                "UPDATE wc_agent_tasks SET verification_evidence_id = ?2 WHERE task_id = ?1",
                params![tasks[0], evidence.evidence_id],
            )
            .unwrap();
        assert!(db.dependencies_satisfied(&tasks[1]).unwrap());
    }
}
