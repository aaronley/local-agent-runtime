import {
  Activity,
  FileText,
  FolderGit2,
  GitBranch,
  List,
  RefreshCw,
  ShieldAlert,
  Wallet,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { RuntimeLanguage } from "../../runtime_i18n.js";
import { translate } from "../../runtime_i18n.js";
import type { RuntimeV2Client } from "../api/client.js";
import {
  ControlPlaneHttpError,
  fetchControlPlaneGoal,
  fetchControlPlaneOverview,
  fetchControlPlaneTask,
  subscribeControlPlaneEvents,
  type ControlPlaneEventStatus,
} from "../api/controlPlane.js";
import { absoluteTime, shortId } from "../model/format.js";
import {
  buildDagGraph,
  computeFocusRoles,
  controlPlaneStateLabel,
  CONTROL_PLANE_STATES,
  evidenceSnapshotsMatch,
  formatMicroUsd,
  overviewGoalIds,
  shortControlPlaneId,
  sumWatermarkMicros,
  type BudgetRunWatermark,
  type ControlPlaneGoalDetail,
  type ControlPlaneOverview,
  type ControlPlaneTaskDetail,
  type FocusMode,
  type TaskAttempt,
  type TaskBudget,
  type TaskDagNode,
  type TaskWorktreeLease,
  type VerificationEvidence,
} from "../model/controlPlane.js";
import styles from "./ControlPlaneWorkbench.module.css";

export type ControlPlaneWorkbenchProps = {
  client: RuntimeV2Client;
  language: RuntimeLanguage;
  onUnauthorized?: () => void;
  fetchImpl?: typeof fetch;
};

type InspectorTab = "worktree" | "live_run" | "evidence" | "budget";
type Availability = "idle" | "loading" | "available" | "stale" | "error" | "denied";

const SSE_STATUS_KEYS: Record<ControlPlaneEventStatus, string> = {
  connecting: "Connecting",
  live: "Live",
  reconnecting: "Reconnecting stream",
  error: "Error",
  closed: "Stream closed",
};

const INSPECTOR_TABS: Array<{ id: InspectorTab; label: string; icon: React.ReactNode }> = [
  { id: "worktree", label: "Worktree", icon: <FolderGit2 size={14} /> },
  { id: "live_run", label: "Live Run", icon: <Activity size={14} /> },
  { id: "evidence", label: "Snapshots", icon: <FileText size={14} /> },
  { id: "budget", label: "Budget", icon: <Wallet size={14} /> },
];

const LEASE_STATE_LABELS: Record<string, string> = {
  provisioning: "Provisioning",
  active: "Active lease",
  verifying_quiesced: "Verifying (Quiesced)",
  integrating: "Integrating",
  released: "Released",
  orphaned: "Orphaned",
  removed: "Removed",
};

const ATTEMPT_STATE_LABELS: Record<string, string> = {
  active: "Attempt active",
  expired: "Attempt expired",
  succeeded: "Attempt succeeded",
  failed: "Attempt failed",
  cancelled: "Attempt cancelled",
};

const VERDICT_LABELS: Record<string, string> = {
  passed: "Evidence passed",
  failed: "Evidence failed",
  stale: "Evidence stale",
  unproven: "Evidence unproven",
};

const COMPLETENESS_LABELS: Record<string, string> = {
  complete: "Snapshot complete",
  incomplete: "Snapshot incomplete",
};

const REVIEWER_VERDICT_LABELS: Record<string, string> = {
  none: "Review none",
  pending: "Review pending",
  approved: "Review approved",
  changes_requested: "Changes requested",
  blocked: "Review blocked",
};

const SCOPE_LABELS: Record<string, string> = {
  goal: "Goal scope",
  task: "Task scope",
  attempt: "Attempt scope",
};

const BUDGET_STATUS_LABELS: Record<string, string> = {
  active: "Budget active",
  warned: "Budget warning",
  exhausted: "Budget exhausted",
};

function enumLabel(labels: Record<string, string>, value: string | null | undefined, fallback: string): string {
  if (!value) return fallback;
  return labels[value] ?? value;
}

const SSE_INITIAL_BACKOFF_MS = 1_000;
const SSE_MAX_BACKOFF_MS = 30_000;

function nodeState(node: TaskDagNode): string {
  return node.projected_state || "outcome_unknown";
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className={styles.field}>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function ControlPlaneWorkbench({
  client,
  language,
  onUnauthorized,
  fetchImpl,
}: ControlPlaneWorkbenchProps) {
  const t = useCallback((value: string) => translate(value, language), [language]);
  const [overview, setOverview] = useState<ControlPlaneOverview | null>(null);
  const [overviewAvailability, setOverviewAvailability] = useState<Availability>("loading");
  const [goalDetail, setGoalDetail] = useState<ControlPlaneGoalDetail | null>(null);
  const [goalAvailability, setGoalAvailability] = useState<Availability>("idle");
  const [selectedGoalId, setSelectedGoalId] = useState("");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [focusMode, setFocusMode] = useState<FocusMode>("full_chain");
  const [outlineOpen, setOutlineOpen] = useState(true);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("worktree");
  const [taskDetail, setTaskDetail] = useState<ControlPlaneTaskDetail | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [sseStatus, setSseStatus] = useState<ControlPlaneEventStatus>("connecting");
  const [sseCursor, setSseCursor] = useState("");
  const cursorRef = useRef("");

  const refresh = useCallback(() => setRefreshTick((value) => value + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    setOverviewAvailability((value) => (value === "available" ? value : "loading"));
    void fetchControlPlaneOverview(client, { limit: 50, signal: controller.signal }).then((response) => {
      if (controller.signal.aborted) return;
      if (response?.status === 401) {
        onUnauthorized?.();
        return;
      }
      if (response?.status === 403) {
        setOverviewAvailability("denied");
        return;
      }
      if (!response?.ok || !response.data) {
        setOverviewAvailability((value) => (value === "available" ? "stale" : "error"));
        return;
      }
      setOverview(response.data);
      setOverviewAvailability("available");
      setSelectedGoalId((current) => current || overviewGoalIds(response.data)[0] || "");
    }).catch(() => {
      if (!controller.signal.aborted) {
        setOverviewAvailability((value) => (value === "available" ? "stale" : "error"));
      }
    });
    return () => controller.abort();
  }, [client, onUnauthorized, refreshTick]);

  useEffect(() => {
    if (!selectedGoalId) {
      setGoalDetail(null);
      setGoalAvailability("idle");
      return;
    }
    const controller = new AbortController();
    setGoalAvailability((value) => (value === "available" ? value : "loading"));
    void fetchControlPlaneGoal(client, selectedGoalId, controller.signal).then((response) => {
      if (controller.signal.aborted) return;
      if (response?.status === 401) {
        onUnauthorized?.();
        return;
      }
      if (response?.status === 403 || response?.status === 404) {
        setGoalDetail(null);
        setGoalAvailability("denied");
        return;
      }
      if (!response?.ok || !response.data) {
        setGoalAvailability((value) => (value === "available" ? "stale" : "error"));
        return;
      }
      const nextGoal = response.data;
      setGoalDetail(nextGoal);
      setGoalAvailability("available");
      setSelectedNodeId((current) => {
        if (!current) return null;
        return nextGoal.task_dag.nodes.some((node) => node.node_id === current) ? current : null;
      });
    }).catch(() => {
      if (!controller.signal.aborted) {
        setGoalAvailability((value) => (value === "available" ? "stale" : "error"));
      }
    });
    return () => controller.abort();
  }, [client, onUnauthorized, refreshTick, selectedGoalId]);

  const token = typeof client.getToken === "function" ? client.getToken() : "";

  useEffect(() => {
    if (token === undefined) return;
    const controller = new AbortController();
    let stopped = false;
    let reconnectTimer: number | undefined;
    let backoffMs = SSE_INITIAL_BACKOFF_MS;
    const resetBackoff = () => {
      backoffMs = SSE_INITIAL_BACKOFF_MS;
    };
    const scheduleReconnect = () => {
      if (stopped || controller.signal.aborted) return;
      setSseStatus("reconnecting");
      const delay = backoffMs;
      backoffMs = Math.min(backoffMs * 2, SSE_MAX_BACKOFF_MS);
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = undefined;
        void connect();
      }, delay);
    };
    const connect = async () => {
      if (stopped) return;
      try {
        await subscribeControlPlaneEvents({
          token,
          fetchImpl,
          lastEventId: cursorRef.current || undefined,
          signal: controller.signal,
          onStatus: (status) => {
            if (!stopped) setSseStatus(status);
          },
          onHeartbeat: resetBackoff,
          onCursor: (cursor) => {
            cursorRef.current = cursor;
            if (!stopped) setSseCursor(cursor);
          },
          onEvent: (event) => {
            resetBackoff();
            if (!stopped && ["plan_state_changed", "task_state_changed", "approval_changed"].includes(event.event)) {
              refresh();
            }
          },
          onLagged: () => {
            resetBackoff();
            cursorRef.current = "";
            if (!stopped) {
              setSseCursor("");
              refresh();
            }
          },
        });
        if (!stopped && !controller.signal.aborted) scheduleReconnect();
      } catch (error) {
        if (stopped || controller.signal.aborted) return;
        if (error instanceof ControlPlaneHttpError && (error.status === 401 || error.status === 403)) {
          setSseStatus("error");
          if (error.status === 401) onUnauthorized?.();
          return;
        }
        scheduleReconnect();
      }
    };
    void connect();
    return () => {
      stopped = true;
      if (reconnectTimer !== undefined) window.clearTimeout(reconnectTimer);
      controller.abort();
    };
  }, [fetchImpl, onUnauthorized, refresh, token]);

  const nodes = goalDetail?.task_dag.nodes ?? [];
  const edges = goalDetail?.task_dag.edges ?? [];
  const graph = useMemo(() => buildDagGraph(nodes, edges), [nodes, edges]);
  const nodeById = useMemo(() => new Map(nodes.map((node) => [node.node_id, node])), [nodes]);
  const selectedNode = selectedNodeId ? nodeById.get(selectedNodeId) ?? null : null;
  const focusRoles = useMemo(
    () => computeFocusRoles(selectedNodeId, graph, focusMode),
    [focusMode, graph, selectedNodeId],
  );

  const selectedTaskId = selectedNode?.task_id ?? null;

  useEffect(() => {
    if (!selectedTaskId) {
      setTaskDetail(null);
      return;
    }
    const controller = new AbortController();
    void fetchControlPlaneTask(client, selectedTaskId, controller.signal).then((response) => {
      if (controller.signal.aborted) return;
      if (response?.status === 401) {
        onUnauthorized?.();
        return;
      }
      setTaskDetail(response?.ok && response.data ? response.data : null);
    }).catch(() => {
      if (!controller.signal.aborted) setTaskDetail(null);
    });
    return () => controller.abort();
  }, [client, onUnauthorized, refreshTick, selectedTaskId]);

  const goalIds = useMemo(() => {
    const ids = overviewGoalIds(overview);
    if (selectedGoalId && !ids.includes(selectedGoalId)) ids.unshift(selectedGoalId);
    const loadedGoalId = goalDetail?.goal.summary?.goal_id;
    if (loadedGoalId && !ids.includes(loadedGoalId)) ids.push(loadedGoalId);
    return ids;
  }, [goalDetail, overview, selectedGoalId]);

  const goalTitle = (goalId: string) => {
    const summary = goalDetail?.goal.summary;
    if (summary && summary.goal_id === goalId) return summary.title || shortControlPlaneId(goalId);
    return shortControlPlaneId(goalId);
  };

  const watermarks = goalDetail?.budget_watermarks?.length
    ? goalDetail.budget_watermarks
    : overview?.budget_watermarks ?? [];
  const totalCostMicros = sumWatermarkMicros(watermarks);
  const pendingApprovalCount =
    goalDetail?.pending_approval_count ?? overview?.summary?.pending_approval_count ?? 0;

  const selectGoal = (goalId: string) => {
    setSelectedGoalId(goalId);
    setSelectedNodeId(null);
    setTaskDetail(null);
    setGoalDetail(null);
    setGoalAvailability(goalId ? "loading" : "idle");
  };

  const toggleNode = (nodeId: string) => {
    setSelectedNodeId((current) => (current === nodeId ? null : nodeId));
  };

  return (
    <div className={styles.controlPlanePage} data-testid="control-plane-workbench">
      <header className={styles.topBar}>
        <div className={styles.topBarTitle}>
          <GitBranch size={16} aria-hidden="true" />
          <h1>{t("Control Plane")}</h1>
          <span className={styles.readOnlyTag}>{t("Read-only")}</span>
        </div>
        <label className={styles.goalSelector}>
          <span>{t("Select Goal")}</span>
          <select
            aria-label={t("Select Goal")}
            value={selectedGoalId}
            onChange={(event) => selectGoal(event.currentTarget.value)}
          >
            {!goalIds.length && <option value="">{t("No Goals with control-plane records")}</option>}
            {goalIds.map((goalId) => (
              <option key={goalId} value={goalId}>{goalTitle(goalId)}</option>
            ))}
          </select>
        </label>
        <span className={styles.ssePulse} data-status={sseStatus} data-testid="sse-pulse">
          <i className={styles.sseDot} aria-hidden="true" />
          {t(SSE_STATUS_KEYS[sseStatus])}
        </span>
        <span className={styles.cursor} data-testid="sse-cursor">
          {t("Cursor")} {sseCursor || "—"}
        </span>
        <span className={styles.budgetMeter} data-testid="budget-meter">
          {t("Budget usage")} <strong>{formatMicroUsd(totalCostMicros)}</strong>
        </span>
        <span className={styles.approvalPill} data-testid="pending-approval-count">
          {t("Pending approvals")} · {pendingApprovalCount}
        </span>
        <button
          type="button"
          className={styles.outlineToggle}
          aria-pressed={outlineOpen}
          onClick={() => setOutlineOpen((value) => !value)}
        >
          <List size={14} aria-hidden="true" />
          {t(outlineOpen ? "Hide outline" : "Show outline")}
        </button>
        <button type="button" className={styles.iconButton} aria-label={t("Refresh")} onClick={refresh}>
          <RefreshCw size={15} aria-hidden="true" />
        </button>
      </header>

      {pendingApprovalCount > 0 && (
        <section className={styles.readOnlyApprovalBanner} role="status" data-testid="readonly-approval-banner">
          <ShieldAlert size={16} aria-hidden="true" />
          <div>
            <strong>{t("Pending approvals")} · {pendingApprovalCount}</strong>
            <p>{t("Pending approvals require a LocalOperatorSession decision in Desktop Approvals. This Runtime Console is read-only.")}</p>
          </div>
          <span className={styles.readOnlyTag}>{t("Read-only")}</span>
        </section>
      )}

      {overviewAvailability === "denied" && (
        <div className={styles.errorState}>{t("Control-plane access requires communication read permission.")}</div>
      )}
      {(overviewAvailability === "error" || overviewAvailability === "stale") && (
        <div className={styles.errorState} role="alert">
          {t(overviewAvailability === "stale"
            ? "Control plane refresh failed; previous data retained."
            : "Control plane could not be loaded.")}
        </div>
      )}

      <div className={styles.workspace} data-outline={outlineOpen ? "open" : "closed"} data-testid="control-plane-workspace">
        {outlineOpen && (
          <aside className={styles.outline} aria-label={t("Task outline")}>
            <div className={styles.railHeader}>
              <span>{t("Task outline")}</span>
              <small>{nodes.length}</small>
            </div>
            {!nodes.length && (
              <div className={styles.emptyState}>
                {t(goalAvailability === "loading" ? "Loading control plane…" : "No tasks or plan steps")}
              </div>
            )}
            <div className={styles.outlineList}>
              {nodes.map((node) => (
                <button
                  key={node.node_id}
                  type="button"
                  className={styles.outlineItem + (selectedNodeId === node.node_id ? " " + styles.outlineItemActive : "")}
                  aria-pressed={selectedNodeId === node.node_id}
                  data-testid={`outline-node-${node.node_id}`}
                  onClick={() => toggleNode(node.node_id)}
                >
                  <span className={styles.stateDot} data-state={nodeState(node)} aria-hidden="true" />
                  <span className={styles.outlineCopy}>
                    <strong>{node.title}</strong>
                    <small>
                      {node.kind === "plan_step" ? t("Plan step") : t("Task")} · {shortControlPlaneId(node.task_id || node.node_id)}
                    </small>
                  </span>
                  <span className={styles.stateBadge} data-state={nodeState(node)}>
                    {t(controlPlaneStateLabel(node.projected_state))}
                  </span>
                </button>
              ))}
            </div>
          </aside>
        )}

        <section className={styles.canvas} aria-label={t("Task DAG")}>
          <div className={styles.canvasHeader}>
            <div className={styles.canvasTitle}>
              <strong>{t("Task DAG")}</strong>
              <small>{nodes.length} {t("nodes")} · {edges.length} {t("edges")}</small>
            </div>
            <div className={styles.focusControls} role="group" aria-label={t("Focus mode")}>
              {([
                ["one_hop", "1-Hop"],
                ["full_chain", "Full Chain"],
                ["all", "Show All"],
              ] as Array<[FocusMode, string]>).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  className={styles.focusButton}
                  aria-pressed={focusMode === mode}
                  onClick={() => setFocusMode(mode)}
                >
                  {t(label)}
                </button>
              ))}
            </div>
          </div>
          <div className={styles.legend} aria-label={t("Legend")}>
            <span className={styles.legendItem}><i className={styles.legendSelected} aria-hidden="true" />{t("Selected")}</span>
            <span className={styles.legendItem}><i className={styles.legendUpstream} aria-hidden="true" />{t("Upstream")}</span>
            <span className={styles.legendItem}><i className={styles.legendDownstream} aria-hidden="true" />{t("Downstream")}</span>
            <span className={styles.legendItem}><i className={styles.legendDimmed} aria-hidden="true" />{t("Unrelated")}</span>
            <span className={styles.legendDivider} aria-hidden="true" />
            {CONTROL_PLANE_STATES.map((state) => (
              <span key={state} className={styles.legendItem}>
                <i className={styles.legendState} data-state={state} aria-hidden="true" />
                {t(controlPlaneStateLabel(state))}
              </span>
            ))}
          </div>
          <div className={styles.dagScroll}>
            {!goalDetail && goalAvailability === "loading" && (
              <div className={styles.emptyState}>{t("Loading control plane…")}</div>
            )}
            {!goalDetail && goalAvailability === "denied" && (
              <div className={styles.emptyState}>{t("Control plane could not be loaded.")}</div>
            )}
            {goalDetail && !nodes.length && (
              <div className={styles.emptyState}>{t("No tasks or plan steps")}</div>
            )}
            {!!nodes.length && (
              <div className={styles.dagColumns}>
                {graph.columns.map((column, index) => (
                  <div className={styles.dagColumn} key={index} data-stage={index}>
                    <div className={styles.dagColumnHeader}>{t("Stage")} {index + 1}</div>
                    {column.map((nodeId) => {
                      const node = nodeById.get(nodeId);
                      if (!node) return null;
                      const role = focusRoles.get(nodeId) ?? "neutral";
                      const className = [
                        styles.dagNode,
                        role === "selected" ? styles.nodeSelected : "",
                        role === "upstream" ? styles.nodeUpstream : "",
                        role === "downstream" ? styles.nodeDownstream : "",
                        role === "dimmed" ? styles.nodeDimmed : "",
                      ].filter(Boolean).join(" ");
                      return (
                        <button
                          key={node.node_id}
                          type="button"
                          className={className}
                          data-testid={`dag-node-${node.node_id}`}
                          data-state={nodeState(node)}
                          data-focus-role={role}
                          aria-pressed={selectedNodeId === node.node_id}
                          onClick={() => toggleNode(node.node_id)}
                        >
                          <span className={styles.nodeStateLabel} data-state={nodeState(node)}>
                            {t(controlPlaneStateLabel(node.projected_state))}
                          </span>
                          <strong>{node.title}</strong>
                          <span className={styles.nodeMeta}>
                            {node.kind === "plan_step" ? t("Plan step") : t("Task")} · {shortControlPlaneId(node.task_id || node.node_id)}
                          </span>
                          {node.pending_approval_count > 0 && (
                            <span className={styles.nodeApprovalBadge}>
                              {t("Pending approvals")} {node.pending_approval_count}
                            </span>
                          )}
                          {node.assignee_agent_id && (
                            <span className={styles.nodeMeta}>{shortId(node.assignee_agent_id)}</span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        <aside className={styles.inspector} aria-label={t("Inspector")}>
          <div className={styles.inspectorTabs} role="tablist" aria-label={t("Inspector")}>
            {INSPECTOR_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={inspectorTab === tab.id}
                className={styles.inspectorTab + (inspectorTab === tab.id ? " " + styles.inspectorTabActive : "")}
                onClick={() => setInspectorTab(tab.id)}
              >
                {tab.icon}
                {t(tab.label)}
              </button>
            ))}
          </div>
          <div className={styles.inspectorBody} role="tabpanel">
            <div className={styles.inspectorSummary}>
              {selectedNode ? (
                <>
                  <strong>{selectedNode.title}</strong>
                  <span className={styles.stateBadge} data-state={nodeState(selectedNode)}>
                    {t(controlPlaneStateLabel(selectedNode.projected_state))}
                  </span>
                </>
              ) : (
                <span className={styles.muted}>{t("Select a node in the DAG to inspect it.")}</span>
              )}
            </div>
            {inspectorTab === "worktree" && (
              <WorktreeInspector
                t={t}
                selectedNode={selectedNode}
                taskDetail={taskDetail}
                goalDetail={goalDetail}
              />
            )}
            {inspectorTab === "live_run" && (
              <LiveRunInspector t={t} selectedNode={selectedNode} taskDetail={taskDetail} goalDetail={goalDetail} />
            )}
            {inspectorTab === "evidence" && (
              <EvidenceInspector t={t} selectedNode={selectedNode} taskDetail={taskDetail} goalDetail={goalDetail} />
            )}
            {inspectorTab === "budget" && (
              <BudgetInspector
                t={t}
                taskDetail={taskDetail}
                watermarks={watermarks}
              />
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}

type Translate = (value: string) => string;

function WorktreeInspector({
  t,
  selectedNode,
  taskDetail,
  goalDetail,
}: {
  t: Translate;
  selectedNode: TaskDagNode | null;
  taskDetail: ControlPlaneTaskDetail | null;
  goalDetail: ControlPlaneGoalDetail | null;
}) {
  const nodeLeases = selectedNode?.leases ?? [];
  const taskLeases = taskDetail?.worktree_leases ?? [];
  const fallbackLeases = goalDetail?.worktree_leases ?? [];
  const leases: TaskWorktreeLease[] = nodeLeases.length
    ? nodeLeases
    : taskLeases.length
      ? taskLeases
      : selectedNode?.task_id
        ? fallbackLeases.filter((lease) => lease.task_id === selectedNode.task_id)
        : fallbackLeases;
  if (!leases.length) return <div className={styles.emptyState}>{t("No worktree lease")}</div>;
  return (
    <div className={styles.cardList}>
      {leases.map((lease) => (
        <section key={lease.lease_id} className={styles.detailCard}>
          <header className={styles.detailCardHeader}>
            <strong>{t(enumLabel(LEASE_STATE_LABELS, lease.state, "Unknown"))}</strong>
            <span className={styles.liveTag} data-live={String(Boolean(lease.live))}>
              {lease.live ? t("Live") : t("Idle")}
            </span>
          </header>
          <dl className={styles.fieldList}>
            <Field label={t("Lease ID")}><code>{lease.lease_id}</code></Field>
            <Field label={t("Task ID")}><code>{lease.task_id}</code></Field>
            <Field label={t("Attempt ID")}><code>{lease.attempt_id}</code></Field>
            <Field label={t("Worktree project")}><code>{lease.worktree_project_id}</code></Field>
            <Field label={t("Root fingerprint")}><code>{lease.worktree_root_fingerprint}</code></Field>
            {lease.worktree_path && <Field label={t("Worktree path")}><code>{lease.worktree_path}</code></Field>}
            {lease.source_project_id && <Field label={t("Source project")}><code>{lease.source_project_id}</code></Field>}
            <Field label={t("Fence")}><code>{lease.attempt_fence}</code></Field>
            <Field label={t("Updated")}>{absoluteTime(lease.updated_at_unix_ms)}</Field>
          </dl>
        </section>
      ))}
    </div>
  );
}

function LiveRunInspector({
  t,
  selectedNode,
  taskDetail,
  goalDetail,
}: {
  t: Translate;
  selectedNode: TaskDagNode | null;
  taskDetail: ControlPlaneTaskDetail | null;
  goalDetail: ControlPlaneGoalDetail | null;
}) {
  const attempts: TaskAttempt[] = taskDetail?.attempts?.length
    ? taskDetail.attempts
    : selectedNode?.attempts ?? (selectedNode?.latest_attempt ? [selectedNode.latest_attempt] : []);
  const transitions = taskDetail?.transitions?.length
    ? taskDetail.transitions
    : goalDetail?.recent_transitions ?? [];
  return (
    <div className={styles.cardList}>
      <section className={styles.detailCard}>
        <h3>{t("Attempts")}</h3>
        {!attempts.length && <div className={styles.emptyState}>{t("No attempts recorded")}</div>}
        {attempts.map((attempt) => (
          <div key={attempt.attempt_id} className={styles.nestedCard}>
            <dl className={styles.fieldList}>
              <Field label={t("Attempt ID")}><code>{attempt.attempt_id}</code></Field>
              <Field label={t("State")}>{t(enumLabel(ATTEMPT_STATE_LABELS, attempt.state, "Unknown"))}</Field>
              <Field label={t("Attempt number")}>{attempt.attempt_number}</Field>
              <Field label={t("Assignee")}><code>{attempt.assignee_agent_id}</code></Field>
              <Field label={t("Lease expires")}>{absoluteTime(attempt.lease_expires_at_unix_ms)}</Field>
              <Field label={t("Lease active")}>{attempt.lease_active ? t("Yes") : t("No")}</Field>
              {attempt.terminal_result && <Field label={t("Terminal result")}>{attempt.terminal_result}</Field>}
              {attempt.terminal_reason && <Field label={t("Terminal reason")}>{attempt.terminal_reason}</Field>}
            </dl>
          </div>
        ))}
      </section>
      <section className={styles.detailCard}>
        <h3>{t("Recent transitions")}</h3>
        {!transitions.length && <div className={styles.emptyState}>{t("No transitions recorded")}</div>}
        {!!transitions.length && (
          <table className={styles.transitionTable}>
            <thead>
              <tr>
                <th>{t("From state")}</th>
                <th>{t("To state")}</th>
                <th>{t("Actor")}</th>
                <th>{t("Created")}</th>
              </tr>
            </thead>
            <tbody>
              {transitions.slice(0, 16).map((transition) => (
                <tr key={`${transition.transition_id}-${transition.task_id}`}>
                  <td>{transition.from_state ? t(controlPlaneStateLabel(transition.from_state)) : "—"}</td>
                  <td>{t(controlPlaneStateLabel(transition.to_state))}</td>
                  <td>{transition.actor || "—"}</td>
                  <td>{absoluteTime(transition.created_at_unix_ms)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function EvidenceInspector({
  t,
  selectedNode,
  taskDetail,
  goalDetail,
}: {
  t: Translate;
  selectedNode: TaskDagNode | null;
  taskDetail: ControlPlaneTaskDetail | null;
  goalDetail: ControlPlaneGoalDetail | null;
}) {
  let evidence: VerificationEvidence[] = [];
  if (taskDetail?.verification_evidence?.length) evidence = taskDetail.verification_evidence;
  else if (selectedNode?.latest_verification_evidence) evidence = [selectedNode.latest_verification_evidence];
  else if (goalDetail?.latest_verification_evidence?.length) {
    evidence = selectedNode?.task_id
      ? goalDetail.latest_verification_evidence.filter((row) => row.task_id === selectedNode.task_id)
      : goalDetail.latest_verification_evidence;
  }
  if (!evidence.length) return <div className={styles.emptyState}>{t("No verification evidence")}</div>;
  return (
    <div className={styles.cardList}>
      {evidence.slice().reverse().slice(0, 4).map((row) => {
        const match = evidenceSnapshotsMatch(row);
        return (
          <section key={row.evidence_id} className={styles.detailCard} data-testid={`evidence-${row.evidence_id}`}>
            <header className={styles.detailCardHeader}>
              <strong>{t(enumLabel(VERDICT_LABELS, row.verdict, "Unknown"))}</strong>
              <span className={match ? styles.hashMatch : styles.hashMismatch} data-testid="snapshot-hash-status" data-match={String(match)}>
                {t(match ? "Snapshot hashes match (pre == post == live)" : "Snapshot hashes differ")}
              </span>
            </header>
            <dl className={styles.fieldList}>
              <Field label={t("Evidence ID")}><code>{row.evidence_id}</code></Field>
              <Field label={t("Completeness")}>{t(enumLabel(COMPLETENESS_LABELS, row.completeness, "Unknown"))}</Field>
              <Field label={t("Ignored policy")}><code>{row.ignored_policy}</code></Field>
              <Field label={t("Snapshot algorithm")}><code>{row.snapshot_algorithm}</code></Field>
              <Field label={t("Control-plane runner")}><code>{row.runner_id}</code></Field>
              <Field label={t("Reviewer")}>{row.reviewer_agent_id ? <code>{row.reviewer_agent_id}</code> : "—"}</Field>
              <Field label={t("Reviewer verdict")}>{t(enumLabel(REVIEWER_VERDICT_LABELS, row.reviewer_verdict, "Unknown"))}</Field>
              <Field label={t("Pre tree snapshot")}><code className={styles.hashValue}>{row.pre_tree_snapshot_sha256}</code></Field>
              <Field label={t("Post tree snapshot")}><code className={styles.hashValue}>{row.post_tree_snapshot_sha256}</code></Field>
              <Field label={t("Live tree snapshot")}><code className={styles.hashValue}>{row.live_tree_snapshot_sha256 || "—"}</code></Field>
              <Field label={t("Pre head")}><code className={styles.hashValue}>{row.pre_head_sha}</code></Field>
              <Field label={t("Post head")}><code className={styles.hashValue}>{row.post_head_sha}</code></Field>
              <Field label={t("Live head")}><code className={styles.hashValue}>{row.live_head_sha || "—"}</code></Field>
              <Field label={t("Created")}>{absoluteTime(row.created_at_unix_ms)}</Field>
            </dl>
          </section>
        );
      })}
    </div>
  );
}

function BudgetInspector({
  t,
  taskDetail,
  watermarks,
}: {
  t: Translate;
  taskDetail: ControlPlaneTaskDetail | null;
  watermarks: BudgetRunWatermark[];
}) {
  const budgets: TaskBudget[] = taskDetail?.budgets ?? [];
  const visibleWatermarks = taskDetail?.budget_watermarks?.length
    ? taskDetail.budget_watermarks
    : watermarks;
  const micros = sumWatermarkMicros(visibleWatermarks);
  return (
    <div className={styles.cardList}>
      <section className={styles.detailCard}>
        <h3>{t("Budget watermarks")}</h3>
        <dl className={styles.fieldList}>
          <Field label={t("Total watermarked cost")}><strong data-testid="inspector-total-micros">{formatMicroUsd(micros)}</strong></Field>
          <Field label={t("Watermarks")}>{visibleWatermarks.length}</Field>
        </dl>
        {!visibleWatermarks.length && <div className={styles.emptyState}>{t("No budget watermarks")}</div>}
        {visibleWatermarks.map((watermark) => (
          <div key={`${watermark.budget_id}-${watermark.run_id}`} className={styles.nestedCard}>
            <dl className={styles.fieldList}>
              <Field label={t("Run ID")}><code>{watermark.run_id}</code></Field>
              <Field label={t("Budget ID")}><code>{watermark.budget_id}</code></Field>
              <Field label={t("Cost")}><strong>{formatMicroUsd(watermark.cost_usd_micros, watermark.currency)}</strong></Field>
              <Field label={t("Peak context tokens")}>{watermark.peak_context_tokens}</Field>
              {watermark.cumulative_tokens !== undefined && (
                <Field label={t("Cumulative tokens")}>{watermark.cumulative_tokens}</Field>
              )}
              <Field label={t("Updated")}>{absoluteTime(watermark.updated_at_unix_ms)}</Field>
            </dl>
          </div>
        ))}
      </section>
      <section className={styles.detailCard}>
        <h3>{t("Budget caps")}</h3>
        {!budgets.length && <div className={styles.emptyState}>{t("No budget records")}</div>}
        {budgets.map((budget) => (
          <div key={budget.budget_id} className={styles.nestedCard}>
            <dl className={styles.fieldList}>
              <Field label={t("Budget ID")}><code>{budget.budget_id}</code></Field>
              <Field label={t("Scope")}>{t(enumLabel(SCOPE_LABELS, budget.scope_kind, "Unknown"))} · <code>{budget.scope_id}</code></Field>
              <Field label={t("Status")}>{t(enumLabel(BUDGET_STATUS_LABELS, budget.status, "Unknown"))}</Field>
              <Field label={t("Max cost")}>{budget.max_cost_usd_micros == null ? "—" : formatMicroUsd(budget.max_cost_usd_micros, budget.currency)}</Field>
              <Field label={t("Used cost")}><strong>{formatMicroUsd(budget.used_cost_usd_micros, budget.currency)}</strong></Field>
              <Field label={t("Max tokens")}>{budget.max_tokens_total ?? "—"}</Field>
              <Field label={t("Used tokens")}>{budget.used_tokens_total}</Field>
              <Field label={t("Max wall time")}>{budget.max_wall_time_secs == null ? "—" : `${budget.max_wall_time_secs}s`}</Field>
              <Field label={t("Used wall time")}>{`${budget.used_wall_time_secs}s`}</Field>
              <Field label={t("Max tool calls")}>{budget.max_tool_calls ?? "—"}</Field>
              <Field label={t("Used tool calls")}>{budget.used_tool_calls}</Field>
              <Field label={t("Max artifact bytes")}>{budget.max_artifact_bytes ?? "—"}</Field>
              <Field label={t("Used artifact bytes")}>{budget.used_artifact_bytes}</Field>
              <Field label={t("Active reservations")}>{budget.active_reservation_count ?? budget.active_reservations?.length ?? 0}</Field>
              {budget.pending_topup_approval_id && (
                <Field label={t("Pending top-up approval")}><code>{budget.pending_topup_approval_id}</code></Field>
              )}
            </dl>
          </div>
        ))}
      </section>
    </div>
  );
}
