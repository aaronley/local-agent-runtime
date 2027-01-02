export const CONTROL_PLANE_STATES = [
  "completed",
  "running",
  "verifying",
  "awaiting_approval",
  "awaiting_input",
  "queued",
  "approved",
  "planned",
  "draft",
  "outcome_unknown",
  "failed",
  "cancelled",
] as const;

export type ControlPlaneState = typeof CONTROL_PLANE_STATES[number];

export const CONTROL_PLANE_STATE_LABELS: Record<ControlPlaneState, string> = {
  completed: "Completed",
  running: "Running",
  verifying: "Verifying",
  awaiting_approval: "Awaiting Approval",
  awaiting_input: "Awaiting Input",
  queued: "Queued",
  approved: "Approved",
  planned: "Planned",
  draft: "Draft",
  outcome_unknown: "Outcome Unknown",
  failed: "Failed",
  cancelled: "Cancelled",
};

export function controlPlaneStateLabel(state: string | null | undefined): string {
  if (!state) return "Unknown";
  return (CONTROL_PLANE_STATE_LABELS as Record<string, string>)[state] || state;
}

export type ControlPlaneOverviewItem = {
  resource_kind: string;
  resource_id: string;
  goal_id?: string | null;
  task_state?: string | null;
  plan_status?: string | null;
  projected_state?: string | null;
  updated_at_unix_ms: number;
};

export type ControlPlaneOverview = {
  principal_scoped: boolean;
  read_only: boolean;
  items: ControlPlaneOverviewItem[];
  pagination: {
    limit: number;
    offset: number;
    returned: number;
    has_more: boolean;
    next_cursor: string;
  };
  summary: {
    returned_items: number;
    pending_approval_count: number;
    active_worktree_lease_count: number;
    budget_count: number;
    generated_at_unix_ms: number;
  };
  active_worktree_leases: TaskWorktreeLease[];
  budget_watermarks: BudgetRunWatermark[];
};

export type TaskAttempt = {
  attempt_id: string;
  task_id: string;
  attempt_number: number;
  assignee_agent_id: string;
  state: string;
  lease_expires_at_unix_ms: number;
  lease_active: boolean;
  attempt_controller_generation?: number;
  created_at_unix_ms: number;
  started_at_unix_ms: number;
  terminal_at_unix_ms?: number | null;
  terminal_result?: string | null;
  terminal_reason?: string | null;
};

export type TaskWorktreeLease = {
  lease_id: string;
  task_id: string;
  attempt_id: string;
  attempt_fence: string;
  worktree_project_id: string;
  worktree_root_fingerprint: string;
  worktree_path?: string | null;
  source_project_id?: string | null;
  state: string;
  live?: boolean;
  created_at_unix_ms: number;
  updated_at_unix_ms: number;
  activated_at_unix_ms?: number | null;
  verifying_quiesced_at_unix_ms?: number | null;
  integrating_at_unix_ms?: number | null;
  orphaned_at_unix_ms?: number | null;
  released_at_unix_ms?: number | null;
  removed_at_unix_ms?: number | null;
};

export type BudgetRunWatermark = {
  budget_id: string;
  run_id: string;
  peak_context_tokens: number;
  cumulative_tokens?: number;
  cost_usd_micros: number;
  currency: string;
  updated_at_unix_ms: number;
};

export type BudgetWorkerReservation = {
  attempt_id: string;
  attempt_fence: string;
  reserved_at_unix_ms: number;
};

export type TaskBudget = {
  budget_id: string;
  scope_kind: string;
  scope_id: string;
  attempt_id?: string | null;
  max_concurrent_workers: number;
  max_wall_time_secs?: number | null;
  max_tool_calls?: number | null;
  max_artifact_bytes?: number | null;
  max_tokens_total?: number | null;
  max_cost_usd_micros?: number | null;
  soft_warn_pct: number;
  exhaustion_action: string;
  status: string;
  used_concurrent_workers: number;
  used_wall_time_secs: number;
  used_tool_calls: number;
  used_artifact_bytes: number;
  used_tokens_total: number;
  used_cost_usd_micros: number;
  currency: string;
  active_reservations?: BudgetWorkerReservation[];
  active_reservation_count?: number;
  run_watermarks?: BudgetRunWatermark[];
  pending_topup_approval_id?: string | null;
  last_topup_approval_id?: string | null;
  created_at_unix_ms: number;
  updated_at_unix_ms: number;
};

export type VerificationEvidence = {
  evidence_id: string;
  task_id?: string;
  attempt_id: string;
  attempt_fence: string;
  run_id?: string | null;
  lease_id?: string | null;
  runner_id: string;
  snapshot_algorithm: string;
  completeness: string;
  ignored_policy: string;
  pre_head_sha: string;
  post_head_sha: string;
  live_head_sha?: string | null;
  pre_tree_snapshot_sha256: string;
  post_tree_snapshot_sha256: string;
  live_tree_snapshot_sha256?: string | null;
  diff_sha256?: string | null;
  verdict: string;
  reviewer_agent_id?: string | null;
  reviewer_verdict: string;
  created_at_unix_ms: number;
};

export type ControlTransition = {
  transition_id: number;
  task_id: string;
  attempt_id?: string | null;
  attempt_fence?: string | null;
  from_state?: string | null;
  to_state: string;
  input_whitelist_hash?: string | null;
  current_phase?: string | null;
  job_refs_json?: string | null;
  evidence_id?: string | null;
  approval_id?: string | null;
  budget_snapshot_json?: string | null;
  failure_class?: string | null;
  recovery_action?: string | null;
  actor?: string | null;
  created_at_unix_ms: number;
};

export type PlanStepSpec = {
  step_id?: string;
  id?: string;
  title: string;
  depends_on?: string[];
};

export type ControlPlanProjection = {
  plan_id: string;
  goal_id: string;
  goal_revision: number;
  approval_status: string;
  plan_spec_sha256: string;
  project_bindings: unknown;
  pending_approval_id?: string | null;
  projected_state?: string | null;
  created_at_unix_ms?: number;
  updated_at_unix_ms?: number;
  spec?: {
    steps?: PlanStepSpec[];
  };
};

export type TaskDagNode = {
  node_id: string;
  task_id?: string | null;
  kind: string;
  plan_id?: string | null;
  goal_step_id?: string | null;
  step_id?: string | null;
  projected_state?: string | null;
  title: string;
  assignee_agent_id?: string | null;
  task_state?: string | null;
  stored_control_state?: string | null;
  pending_approval_count: number;
  latest_attempt?: TaskAttempt | null;
  attempts: TaskAttempt[];
  depends_on: string[];
  leases: TaskWorktreeLease[];
  latest_verification_evidence?: VerificationEvidence | null;
};

export type TaskDagEdge = {
  from: string;
  to: string;
  kind: string;
};

export type ControlPlaneGoalDetail = {
  principal_scoped: boolean;
  read_only: boolean;
  goal: {
    summary?: {
      goal_id: string;
      title: string;
      lifecycle: string;
      revision: number;
      created_at_unix_ms?: number;
      updated_at_unix_ms?: number;
      terminal_at_unix_ms?: number | null;
    };
    objective?: string;
    plan?: {
      completion_conditions?: string[];
    };
  };
  control_plans: ControlPlanProjection[];
  task_dag: {
    nodes: TaskDagNode[];
    edges: TaskDagEdge[];
  };
  worktree_leases: TaskWorktreeLease[];
  budget_watermarks: BudgetRunWatermark[];
  latest_verification_evidence: VerificationEvidence[];
  recent_transitions: ControlTransition[];
  pending_approval_count: number;
  generated_at_unix_ms: number;
};

export type ControlPlaneTaskDetail = {
  principal_scoped: boolean;
  read_only: boolean;
  task: {
    summary: {
      task_id: string;
      title: string;
      state: string;
      assignee_agent_id?: string | null;
      created_at_unix_ms?: number;
      updated_at_unix_ms?: number;
    };
    instruction?: string;
  };
  projected_state?: string | null;
  control_state?: string | null;
  pending_approval_count: number;
  attempts: TaskAttempt[];
  active_attempt_count: number;
  worktree_leases: TaskWorktreeLease[];
  live_worktree_lease_count: number;
  verification_evidence: VerificationEvidence[];
  latest_verification_evidence?: VerificationEvidence | null;
  budgets: TaskBudget[];
  budget_watermarks: BudgetRunWatermark[];
  transitions: ControlTransition[];
  generated_at_unix_ms: number;
};

export type FocusMode = "one_hop" | "full_chain" | "all";
export type FocusRole = "selected" | "upstream" | "downstream" | "dimmed" | "neutral";

export type DagGraph = {
  nodeIds: string[];
  predecessors: Map<string, string[]>;
  successors: Map<string, string[]>;
  columns: string[][];
  stageByNode: Map<string, number>;
};

export function buildDagGraph(nodes: TaskDagNode[], edges: TaskDagEdge[]): DagGraph {
  const nodeIds = nodes.map((node) => node.node_id);
  const nodeSet = new Set(nodeIds);
  const predecessorSets = new Map<string, Set<string>>();
  const successorSets = new Map<string, Set<string>>();
  for (const id of nodeIds) {
    predecessorSets.set(id, new Set());
    successorSets.set(id, new Set());
  }
  for (const edge of edges) {
    if (!edge.from || !edge.to || edge.from === edge.to) continue;
    if (!nodeSet.has(edge.from) || !nodeSet.has(edge.to)) continue;
    successorSets.get(edge.from)!.add(edge.to);
    predecessorSets.get(edge.to)!.add(edge.from);
  }
  const predecessors = new Map<string, string[]>();
  const successors = new Map<string, string[]>();
  for (const id of nodeIds) {
    predecessors.set(id, nodeIds.filter((other) => predecessorSets.get(id)!.has(other)));
    successors.set(id, nodeIds.filter((other) => successorSets.get(id)!.has(other)));
  }
  const indegree = new Map<string, number>();
  const level = new Map<string, number>();
  const queue: string[] = [];
  for (const id of nodeIds) {
    const count = predecessorSets.get(id)!.size;
    indegree.set(id, count);
    if (count === 0) {
      queue.push(id);
      level.set(id, 0);
    }
  }
  let maxLevel = 0;
  while (queue.length > 0) {
    const current = queue.shift() as string;
    const currentLevel = level.get(current) ?? 0;
    maxLevel = Math.max(maxLevel, currentLevel);
    for (const next of successorSets.get(current)!) {
      level.set(next, Math.max(level.get(next) ?? 0, currentLevel + 1));
      const remaining = (indegree.get(next) ?? 1) - 1;
      indegree.set(next, remaining);
      if (remaining === 0) queue.push(next);
    }
  }
  for (const id of nodeIds) {
    if (!level.has(id)) level.set(id, 0);
  }
  const stageByNode = new Map<string, number>();
  for (const id of nodeIds) stageByNode.set(id, level.get(id) ?? 0);
  const maxStage = Math.max(0, ...Array.from(stageByNode.values()));
  const columns: string[][] = Array.from({ length: maxStage + 1 }, () => []);
  for (const id of nodeIds) columns[stageByNode.get(id) ?? 0].push(id);
  return { nodeIds, predecessors, successors, columns, stageByNode };
}

function collectReachable(startId: string, adjacency: Map<string, string[]>, transitive: boolean): Set<string> {
  const found = new Set<string>();
  const direct = adjacency.get(startId) ?? [];
  if (!transitive) {
    for (const id of direct) found.add(id);
    return found;
  }
  const pending = [...direct];
  while (pending.length > 0) {
    const current = pending.shift() as string;
    if (current === startId || found.has(current)) continue;
    found.add(current);
    for (const next of adjacency.get(current) ?? []) {
      if (!found.has(next)) pending.push(next);
    }
  }
  return found;
}

export function computeFocusRoles(
  selectedNodeId: string | null,
  graph: DagGraph,
  mode: FocusMode,
): Map<string, FocusRole> {
  const roles = new Map<string, FocusRole>();
  for (const id of graph.nodeIds) roles.set(id, "neutral");
  if (!selectedNodeId || !roles.has(selectedNodeId)) return roles;
  roles.set(selectedNodeId, "selected");
  if (mode === "all") return roles;
  const transitive = mode === "full_chain";
  const upstream = collectReachable(selectedNodeId, graph.predecessors, transitive);
  const downstream = collectReachable(selectedNodeId, graph.successors, transitive);
  for (const id of graph.nodeIds) {
    if (id === selectedNodeId) continue;
    if (upstream.has(id)) roles.set(id, "upstream");
    else if (downstream.has(id)) roles.set(id, "downstream");
    else roles.set(id, "dimmed");
  }
  return roles;
}

export function toMicros(value: number | string | bigint | null | undefined): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return 0n;
    return BigInt(Math.trunc(value));
  }
  const text = String(value ?? "").trim();
  return /^-?\d+$/.test(text) ? BigInt(text) : 0n;
}

export function sumWatermarkMicros(watermarks: BudgetRunWatermark[] | null | undefined): bigint {
  let total = 0n;
  if (!Array.isArray(watermarks)) return total;
  for (const watermark of watermarks) {
    total += toMicros(watermark.cost_usd_micros);
  }
  return total;
}

export function formatMicroUsd(value: number | string | bigint | null | undefined, currency = "USD"): string {
  const micros = toMicros(value);
  const negative = micros < 0n;
  const absolute = negative ? -micros : micros;
  const whole = absolute / 1_000_000n;
  const fraction = (absolute % 1_000_000n).toString().padStart(6, "0");
  const prefix = currency === "USD" ? "$" : `${currency} `;
  return `${negative ? "-" : ""}${prefix}${whole}.${fraction}`;
}

export function evidenceSnapshotsMatch(evidence: VerificationEvidence | null | undefined): boolean {
  if (!evidence) return false;
  const pre = evidence.pre_tree_snapshot_sha256;
  const post = evidence.post_tree_snapshot_sha256;
  const live = evidence.live_tree_snapshot_sha256;
  return Boolean(pre && post && live && pre === post && post === live);
}

export function overviewGoalIds(overview: ControlPlaneOverview | null | undefined): string[] {
  if (!overview || !Array.isArray(overview.items)) return [];
  const ids: string[] = [];
  for (const item of overview.items) {
    if (item.goal_id && !ids.includes(item.goal_id)) ids.push(item.goal_id);
  }
  return ids;
}

export function shortControlPlaneId(value: string | null | undefined, limit = 18): string {
  if (!value) return "—";
  if (value.length <= limit) return value;
  const head = Math.max(4, Math.ceil((limit - 1) / 2));
  return `${value.slice(0, head)}…${value.slice(value.length - (limit - 1 - head))}`;
}
