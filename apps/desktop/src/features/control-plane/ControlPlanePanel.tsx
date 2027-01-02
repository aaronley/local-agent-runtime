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
import { isTauri } from "@tauri-apps/api/core";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLocale, type MessageKey } from "../../i18n/locale";
import type { ApprovalOrigin, HumanApproval } from "../../models/approvals";
import { decideApproval, listPendingApprovals, type ApprovalsApiOptions } from "../approvals/approvals-api";
import {
  ControlPlaneHttpError,
  fetchControlPlaneGoal,
  fetchControlPlaneOverview,
  fetchControlPlaneTask,
  subscribeControlPlaneEvents,
  type ControlPlaneEventStatus,
  type ControlPlaneRuntimeOptions,
} from "./control-plane-api";
import {
  buildDagGraph,
  computeFocusRoles,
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
} from "../../models/controlPlane";
import styles from "./ControlPlanePanel.module.css";

export type ControlPlanePanelProps = {
  baseUrl?: string;
  /** Runtime-console credential used only for browser/test direct /api/runtime-console/* reads. */
  runtimeToken?: string;
  /** LocalOperatorSession credential used strictly for /api/admin/approvals/* decisions. */
  operatorToken?: string;
  fetchImpl?: typeof fetch;
  initialGoalId?: string;
  pollIntervalMs?: number;
  onPendingCount?: (count: number) => void;
  onUnauthorized?: () => void;
};

type InspectorTab = "worktree" | "live_run" | "evidence" | "budget";
type Availability = "idle" | "loading" | "available" | "stale" | "error" | "denied";

const STATE_KEYS: Record<string, MessageKey> = {
  completed: "controlPlane.state.completed",
  running: "controlPlane.state.running",
  verifying: "controlPlane.state.verifying",
  awaiting_approval: "controlPlane.state.awaiting_approval",
  awaiting_input: "controlPlane.state.awaiting_input",
  queued: "controlPlane.state.queued",
  approved: "controlPlane.state.approved",
  planned: "controlPlane.state.planned",
  draft: "controlPlane.state.draft",
  outcome_unknown: "controlPlane.state.outcome_unknown",
  failed: "controlPlane.state.failed",
  cancelled: "controlPlane.state.cancelled",
};

const LEASE_KEYS: Record<string, MessageKey> = {
  provisioning: "controlPlane.lease.provisioning",
  active: "controlPlane.lease.active",
  verifying_quiesced: "controlPlane.lease.verifying_quiesced",
  integrating: "controlPlane.lease.integrating",
  released: "controlPlane.lease.released",
  orphaned: "controlPlane.lease.orphaned",
  removed: "controlPlane.lease.removed",
};

const ATTEMPT_STATE_KEYS: Record<string, MessageKey> = {
  active: "controlPlane.attemptState.active",
  expired: "controlPlane.attemptState.expired",
  succeeded: "controlPlane.attemptState.succeeded",
  failed: "controlPlane.attemptState.failed",
  cancelled: "controlPlane.attemptState.cancelled",
};

const BUDGET_STATUS_KEYS: Record<string, MessageKey> = {
  active: "controlPlane.budgetStatus.active",
  warned: "controlPlane.budgetStatus.warned",
  exhausted: "controlPlane.budgetStatus.exhausted",
};

const VERDICT_KEYS: Record<string, MessageKey> = {
  passed: "controlPlane.verdict.passed",
  failed: "controlPlane.verdict.failed",
  stale: "controlPlane.verdict.stale",
  unproven: "controlPlane.verdict.unproven",
};

const COMPLETENESS_KEYS: Record<string, MessageKey> = {
  complete: "controlPlane.completeness.complete",
  incomplete: "controlPlane.completeness.incomplete",
};

const REVIEWER_KEYS: Record<string, MessageKey> = {
  none: "controlPlane.reviewer.none",
  pending: "controlPlane.reviewer.pending",
  approved: "controlPlane.reviewer.approved",
  changes_requested: "controlPlane.reviewer.changes_requested",
  blocked: "controlPlane.reviewer.blocked",
};

const SCOPE_KEYS: Record<string, MessageKey> = {
  goal: "controlPlane.scope.goal",
  task: "controlPlane.scope.task",
  attempt: "controlPlane.scope.attempt",
};

const SSE_KEYS: Record<ControlPlaneEventStatus, MessageKey> = {
  connecting: "controlPlane.sse.connecting",
  live: "controlPlane.sse.live",
  reconnecting: "controlPlane.sse.reconnecting",
  error: "controlPlane.sse.error",
  closed: "controlPlane.sse.closed",
};

const ORIGIN_KEYS: Record<ApprovalOrigin, MessageKey> = {
  tool_gate: "approvals.origin.tool_gate",
  plan_approval: "approvals.origin.plan_approval",
  acp_permission: "approvals.origin.acp_permission",
  budget_topup: "approvals.origin.budget_topup",
};

const BINDING_KEYS: Record<string, MessageKey> = {
  plan_id: "approvals.binding.plan_id",
  goal_id: "approvals.binding.goal_id",
  goal_revision: "approvals.binding.goal_revision",
  plan_spec_sha256: "approvals.binding.plan_spec_sha256",
  run_id: "approvals.binding.run_id",
  provider_instance_id: "approvals.binding.provider_instance_id",
  session_id: "approvals.binding.session_id",
  rpc_request_id: "approvals.binding.rpc_request_id",
  option_id: "approvals.binding.option_id",
  attempt_fence: "approvals.binding.attempt_fence",
  budget_id: "approvals.binding.budget_id",
  scope_kind: "approvals.binding.scope_kind",
  scope_id: "approvals.binding.scope_id",
  attempt_id: "approvals.binding.attempt_id",
  cap_delta: "approvals.binding.cap_delta",
  expected_status: "approvals.binding.expected_status",
  dimension: "approvals.binding.dimension",
};

function originOf(approval: HumanApproval): ApprovalOrigin {
  return approval.approval_origin && ORIGIN_KEYS[approval.approval_origin] ? approval.approval_origin : "tool_gate";
}

function bindingEntries(approval: HumanApproval): Array<[string, string]> {
  const bindings = approval.origin_binding_redacted;
  if (!bindings || typeof bindings !== "object") return [];
  return Object.entries(bindings).filter(([key, value]) => key !== "approval_origin" && value !== null && value !== undefined);
}

function statusOf(error: unknown): number {
  if (error instanceof ControlPlaneHttpError) return error.status;
  if (error && typeof error === "object") {
    const record = error as { code?: unknown; diagnostic?: { http_status?: unknown } };
    if (typeof record.diagnostic?.http_status === "number") return record.diagnostic.http_status;
    if (record.code === "workspace_authentication_required") return 401;
    if (record.code === "workspace_permission_denied") return 403;
  }
  return 0;
}

function isAbortError(error: unknown): boolean {
  return error instanceof DOMException
    ? error.name === "AbortError"
    : Boolean(error && typeof error === "object" && (error as { name?: string }).name === "AbortError");
}

export function ControlPlanePanel({
  baseUrl,
  runtimeToken,
  operatorToken,
  fetchImpl,
  initialGoalId,
  pollIntervalMs = 5000,
  onPendingCount,
  onUnauthorized,
}: ControlPlanePanelProps) {
  const { t } = useLocale();
  const tauri = isTauri();
  const runtimeAccess = tauri || Boolean(runtimeToken);
  const approvalsEnabled = Boolean(operatorToken) && Boolean(baseUrl || tauri);
  const api = useMemo<ControlPlaneRuntimeOptions | null>(
    () => (runtimeAccess ? { baseUrl: baseUrl ?? "", runtimeToken: runtimeToken ?? "", fetchImpl } : null),
    [runtimeAccess, baseUrl, runtimeToken, fetchImpl],
  );
  const approvalsOptions = useMemo<ApprovalsApiOptions | null>(
    () => (approvalsEnabled ? { baseUrl: baseUrl ?? "", operatorToken: operatorToken as string, fetchImpl } : null),
    [approvalsEnabled, baseUrl, operatorToken, fetchImpl],
  );
  const [overview, setOverview] = useState<ControlPlaneOverview | null>(null);
  const [overviewAvailability, setOverviewAvailability] = useState<Availability>("loading");
  const [goalDetail, setGoalDetail] = useState<ControlPlaneGoalDetail | null>(null);
  const [goalAvailability, setGoalAvailability] = useState<Availability>("idle");
  const [selectedGoalId, setSelectedGoalId] = useState(initialGoalId ?? "");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [focusMode, setFocusMode] = useState<FocusMode>("full_chain");
  const [outlineOpen, setOutlineOpen] = useState(true);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("worktree");
  const [taskDetail, setTaskDetail] = useState<ControlPlaneTaskDetail | null>(null);
  const [pendingApprovals, setPendingApprovals] = useState<HumanApproval[]>([]);
  const [approvalError, setApprovalError] = useState(false);
  const [busyApprovalId, setBusyApprovalId] = useState<string | null>(null);
  const [refreshTick, setRefreshTick] = useState(0);
  const [sseStatus, setSseStatus] = useState<ControlPlaneEventStatus>("connecting");
  const [sseCursor, setSseCursor] = useState("");
  const cursorRef = useRef("");

  const refresh = useCallback(() => setRefreshTick((value) => value + 1), []);

  const stateLabel = useCallback(
    (state: string | null | undefined) => {
      if (!state) return t("controlPlane.unknown");
      return STATE_KEYS[state] ? t(STATE_KEYS[state]) : state;
    },
    [t],
  );
  const leaseStateLabel = useCallback(
    (state: string | null | undefined) => {
      if (!state) return t("controlPlane.unknown");
      return LEASE_KEYS[state] ? t(LEASE_KEYS[state]) : state;
    },
    [t],
  );
  const attemptStateLabel = useCallback(
    (state: string | null | undefined) => {
      if (!state) return t("controlPlane.unknown");
      return ATTEMPT_STATE_KEYS[state] ? t(ATTEMPT_STATE_KEYS[state]) : state;
    },
    [t],
  );
  const verdictLabel = useCallback(
    (value: string | null | undefined) => (value && VERDICT_KEYS[value] ? t(VERDICT_KEYS[value]) : value || t("controlPlane.unknown")),
    [t],
  );
  const completenessLabel = useCallback(
    (value: string | null | undefined) => (value && COMPLETENESS_KEYS[value] ? t(COMPLETENESS_KEYS[value]) : value || t("controlPlane.unknown")),
    [t],
  );
  const reviewerLabel = useCallback(
    (value: string | null | undefined) => (value && REVIEWER_KEYS[value] ? t(REVIEWER_KEYS[value]) : value || t("controlPlane.unknown")),
    [t],
  );
  const budgetStatusLabel = useCallback(
    (value: string | null | undefined) => (value && BUDGET_STATUS_KEYS[value] ? t(BUDGET_STATUS_KEYS[value]) : value || t("controlPlane.unknown")),
    [t],
  );
  const scopeLabel = useCallback(
    (value: string | null | undefined) => (value && SCOPE_KEYS[value] ? t(SCOPE_KEYS[value]) : value || t("controlPlane.unknown")),
    [t],
  );

  const handleRequestError = useCallback(
    (error: unknown, setAvailability: React.Dispatch<React.SetStateAction<Availability>>) => {
      if (isAbortError(error)) return;
      const status = statusOf(error);
      if (status === 401 || status === 403) {
        setAvailability("denied");
        return;
      }
      setAvailability((value) => (value === "available" ? "stale" : "error"));
    },
    [],
  );

  useEffect(() => {
    if (!api) return;
    const controller = new AbortController();
    setOverviewAvailability((value) => (value === "available" ? value : "loading"));
    void fetchControlPlaneOverview(api, { limit: 50, signal: controller.signal }).then((data) => {
      if (controller.signal.aborted) return;
      setOverview(data);
      setOverviewAvailability("available");
      setSelectedGoalId((current) => current || overviewGoalIds(data)[0] || initialGoalId || "");
    }).catch((error) => {
      if (!controller.signal.aborted) handleRequestError(error, setOverviewAvailability);
    });
    return () => controller.abort();
  }, [api, handleRequestError, initialGoalId, refreshTick]);

  useEffect(() => {
    if (!api || !selectedGoalId) {
      setGoalDetail(null);
      setGoalAvailability("idle");
      return;
    }
    const controller = new AbortController();
    setGoalAvailability((value) => (value === "available" ? value : "loading"));
    void fetchControlPlaneGoal(api, selectedGoalId, controller.signal).then((data) => {
      if (controller.signal.aborted) return;
      setGoalDetail(data);
      setGoalAvailability("available");
      setSelectedNodeId((current) => (current && data.task_dag.nodes.some((node) => node.node_id === current) ? current : null));
    }).catch((error) => {
      if (controller.signal.aborted) return;
      const status = statusOf(error);
      if (status === 401 || status === 403 || status === 404) {
        setGoalDetail(null);
        setGoalAvailability("denied");
        return;
      }
      handleRequestError(error, setGoalAvailability);
    });
    return () => controller.abort();
  }, [api, handleRequestError, refreshTick, selectedGoalId]);

  useEffect(() => {
    if (!tauri || !api) return;
    setSseStatus(
      overviewAvailability === "available"
        ? "live"
        : overviewAvailability === "denied" || overviewAvailability === "error"
          ? "error"
          : overviewAvailability === "stale"
            ? "reconnecting"
            : "connecting",
    );
  }, [api, overviewAvailability, tauri]);

  useEffect(() => {
    if (!tauri || !api) return;
    if (pollIntervalMs <= 0) return;
    let stopped = false;
    let timer: number | undefined;
    const period = Math.max(1_000, pollIntervalMs);
    const schedule = () => {
      if (stopped) return;
      timer = window.setTimeout(() => {
        if (stopped) return;
        refresh();
        schedule();
      }, period);
    };
    schedule();
    return () => {
      stopped = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [api, pollIntervalMs, refresh, tauri]);

  useEffect(() => {
    if (tauri) return;
    if (!runtimeToken) {
      setSseStatus("closed");
      return;
    }
    const controller = new AbortController();
    let stopped = false;
    let reconnectTimer: number | undefined;
    let backoffMs = 1_000;
    const earliestRetryMs = 1_000;
    const latestRetryMs = 30_000;
    const resetBackoff = () => {
      backoffMs = earliestRetryMs;
    };
    const scheduleReconnect = () => {
      if (stopped || controller.signal.aborted) return;
      setSseStatus("reconnecting");
      const delay = backoffMs;
      backoffMs = Math.min(backoffMs * 2, latestRetryMs);
      reconnectTimer = window.setTimeout(() => {
        reconnectTimer = undefined;
        void connect();
      }, delay);
    };
    const connect = async () => {
      if (stopped) return;
      try {
        await subscribeControlPlaneEvents({
          baseUrl: baseUrl ?? "",
          runtimeToken,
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
  }, [baseUrl, fetchImpl, onUnauthorized, refresh, runtimeToken, tauri]);

  useEffect(() => {
    if (!approvalsEnabled || !approvalsOptions) return;
    let cancelled = false;
    const load = async () => {
      try {
        const rows = await listPendingApprovals(approvalsOptions);
        if (!cancelled) {
          setPendingApprovals(rows);
          setApprovalError(false);
          onPendingCount?.(rows.length);
        }
      } catch {
        if (!cancelled) setApprovalError(true);
      }
    };
    void load();
    const timer = pollIntervalMs > 0 ? window.setInterval(() => { void load(); }, pollIntervalMs) : undefined;
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearInterval(timer);
    };
  }, [approvalsEnabled, approvalsOptions, onPendingCount, pollIntervalMs, refreshTick]);

  const nodes = goalDetail?.task_dag.nodes ?? [];
  const edges = goalDetail?.task_dag.edges ?? [];
  const graph = useMemo(() => buildDagGraph(nodes, edges), [nodes, edges]);
  const nodeById = useMemo(() => new Map(nodes.map((node) => [node.node_id, node])), [nodes]);
  const selectedNode = selectedNodeId ? nodeById.get(selectedNodeId) ?? null : null;
  const focusRoles = useMemo(() => computeFocusRoles(selectedNodeId, graph, focusMode), [focusMode, graph, selectedNodeId]);
  const selectedTaskId = selectedNode?.task_id ?? null;

  useEffect(() => {
    if (!api || !selectedTaskId) {
      setTaskDetail(null);
      return;
    }
    const controller = new AbortController();
    void fetchControlPlaneTask(api, selectedTaskId, controller.signal).then((data) => {
      if (!controller.signal.aborted) setTaskDetail(data);
    }).catch((error) => {
      if (!controller.signal.aborted && !isAbortError(error)) setTaskDetail(null);
    });
    return () => controller.abort();
  }, [api, refreshTick, selectedTaskId]);

  const goalIds = useMemo(() => {
    const ids = overviewGoalIds(overview);
    if (selectedGoalId && !ids.includes(selectedGoalId)) ids.unshift(selectedGoalId);
    const loaded = goalDetail?.goal.summary?.goal_id;
    if (loaded && !ids.includes(loaded)) ids.push(loaded);
    return ids;
  }, [goalDetail, overview, selectedGoalId]);

  const goalTitle = (goalId: string) => {
    const summary = goalDetail?.goal.summary;
    if (summary && summary.goal_id === goalId) return summary.title || shortControlPlaneId(goalId);
    return shortControlPlaneId(goalId);
  };

  const watermarks = goalDetail?.budget_watermarks?.length ? goalDetail.budget_watermarks : overview?.budget_watermarks ?? [];
  const totalCostMicros = sumWatermarkMicros(watermarks);
  const pendingCount = Math.max(
    pendingApprovals.length,
    goalDetail?.pending_approval_count ?? 0,
    overview?.summary?.pending_approval_count ?? 0,
  );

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

  const decidePending = async (approvalId: string, decision: "approve" | "deny" | "revoke") => {
    if (!approvalsOptions || busyApprovalId) return;
    setBusyApprovalId(approvalId);
    try {
      await decideApproval(approvalsOptions, approvalId, decision);
      setPendingApprovals((rows) => {
        const next = rows.filter((row) => row.approval_id !== approvalId);
        onPendingCount?.(next.length);
        return next;
      });
      setApprovalError(false);
      refresh();
    } catch {
      setApprovalError(true);
    } finally {
      setBusyApprovalId(null);
    }
  };

  if (!runtimeAccess) {
    return (
      <section className={"page-section " + styles.controlPlanePage} data-webcodex-page="control-plane" aria-labelledby="control-plane-title">
        <header className={styles.topBar}>
          <div className={styles.topBarTitle}>
            <GitBranch size={16} aria-hidden="true" />
            <h1 id="control-plane-title">{t("controlPlane.title")}</h1>
          </div>
        </header>
        <p className={styles.unavailable}>{t("controlPlane.localOnly")}</p>
      </section>
    );
  }

  return (
    <section className={"page-section " + styles.controlPlanePage} data-webcodex-page="control-plane" aria-labelledby="control-plane-title">
      <header className={styles.topBar}>
        <div className={styles.topBarTitle}>
          <GitBranch size={16} aria-hidden="true" />
          <h1 id="control-plane-title">{t("controlPlane.title")}</h1>
          <span className={styles.operatorTag}>{t("controlPlane.operatorTag")}</span>
        </div>
        <label className={styles.goalSelector}>
          <span>{t("controlPlane.selectGoal")}</span>
          <select aria-label={t("controlPlane.selectGoal")} value={selectedGoalId} onChange={(event) => selectGoal(event.currentTarget.value)}>
            {!goalIds.length && <option value="">{t("controlPlane.noGoals")}</option>}
            {goalIds.map((goalId) => <option key={goalId} value={goalId}>{goalTitle(goalId)}</option>)}
          </select>
        </label>
        <span className={styles.ssePulse} data-status={sseStatus} data-testid="desktop-sse-pulse">
          <i className={styles.sseDot} aria-hidden="true" />
          {t(SSE_KEYS[sseStatus])}
        </span>
        {(!tauri || sseCursor) && (
          <span className={styles.cursor} data-testid="desktop-sse-cursor">{t("controlPlane.cursor")} {sseCursor || "—"}</span>
        )}
        <span className={styles.budgetMeter} data-testid="desktop-budget-meter">
          {t("controlPlane.budgetUsage")} <strong>{formatMicroUsd(totalCostMicros)}</strong>
        </span>
        <span className={styles.approvalPill} data-testid="desktop-pending-approval-count">
          {t("controlPlane.pendingApprovals")} · {pendingCount}
        </span>
        <button type="button" className={styles.outlineToggle} aria-pressed={outlineOpen} onClick={() => setOutlineOpen((value) => !value)}>
          <List size={14} aria-hidden="true" />
          {t(outlineOpen ? "controlPlane.hideOutline" : "controlPlane.showOutline")}
        </button>
        <button type="button" className={styles.iconButton} aria-label={t("controlPlane.refresh")} onClick={refresh}>
          <RefreshCw size={15} aria-hidden="true" />
        </button>
      </header>

      {overviewAvailability === "denied" && (
        <div className={styles.errorState} role="alert">{t("controlPlane.denied")}</div>
      )}
      {(overviewAvailability === "error" || overviewAvailability === "stale") && (
        <div className={styles.errorState} role="alert">
          {t(overviewAvailability === "stale" ? "controlPlane.refreshError" : "controlPlane.loadError")}
        </div>
      )}

      {pendingCount > 0 && (
        <section className={styles.approvalBanner} data-testid="desktop-approval-banner" aria-label={t("controlPlane.approvals.title")}>
          <header className={styles.approvalBannerHeader}>
            <ShieldAlert size={16} aria-hidden="true" />
            <strong>{t("controlPlane.approvals.title")} · {pendingCount}</strong>
            <span className={styles.approvalBannerBody}>{t("controlPlane.approvals.body")}</span>
          </header>
          {approvalError && <p role="alert" className={styles.approvalError}>{t("controlPlane.approvals.error")}</p>}
          {!pendingApprovals.length && (
            <p className={styles.emptyInline}>
              {t(approvalsEnabled ? "controlPlane.approvals.loading" : "approvals.localOnly")}
            </p>
          )}
          {!!pendingApprovals.length && (
            <div className={styles.approvalList}>
              {pendingApprovals.map((approval) => {
                const origin = originOf(approval);
                const bindings = bindingEntries(approval);
                return (
                  <article key={approval.approval_id} className={styles.approvalRow} data-approval-origin={origin} data-testid={`pending-approval-${approval.approval_id}`}>
                    <div className={styles.approvalCopy}>
                      <div className={styles.approvalTitleRow}>
                        <span className={styles.originBadge} data-origin={origin}>{t(ORIGIN_KEYS[origin])}</span>
                        <strong>{approval.tool_name}</strong>
                        {approval.project && <span className={styles.muted}>{approval.project}</span>}
                      </div>
                      <p>{approval.action_summary}</p>
                      {bindings.length > 0 && (
                        <dl className={styles.bindingList} aria-label={t("approvals.bindings")}>
                          {bindings.map(([key, value]) => (
                            <div key={key}>
                              <dt>{BINDING_KEYS[key] ? t(BINDING_KEYS[key]) : key}</dt>
                              <dd><code>{value}</code></dd>
                            </div>
                          ))}
                        </dl>
                      )}
                    </div>
                    <div className={styles.approvalActions}>
                      <button
                        type="button"
                        className={styles.approveButton}
                        data-testid={`approval-approve-${approval.approval_id}`}
                        disabled={busyApprovalId === approval.approval_id}
                        onClick={() => void decidePending(approval.approval_id, "approve")}
                      >
                        {t("controlPlane.approvals.approveOnce")}
                      </button>
                      <button
                        type="button"
                        className={styles.denyButton}
                        data-testid={`approval-deny-${approval.approval_id}`}
                        disabled={busyApprovalId === approval.approval_id}
                        onClick={() => void decidePending(approval.approval_id, "deny")}
                      >
                        {t("controlPlane.approvals.deny")}
                      </button>
                      <button
                        type="button"
                        className={styles.revokeButton}
                        data-testid={`approval-revoke-${approval.approval_id}`}
                        disabled={busyApprovalId === approval.approval_id}
                        onClick={() => void decidePending(approval.approval_id, "revoke")}
                      >
                        {t("controlPlane.approvals.revoke")}
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </section>
      )}

      <div className={styles.workspace} data-outline={outlineOpen ? "open" : "closed"}>
        {outlineOpen && (
          <aside className={styles.outline} aria-label={t("controlPlane.outline")}>
            <div className={styles.railHeader}>
              <span>{t("controlPlane.outline")}</span>
              <small>{nodes.length}</small>
            </div>
            {!nodes.length && (
              <div className={styles.emptyState}>{t(goalAvailability === "loading" ? "controlPlane.loading" : "controlPlane.noTasks")}</div>
            )}
            <div className={styles.outlineList}>
              {nodes.map((node) => (
                <button
                  key={node.node_id}
                  type="button"
                  className={styles.outlineItem + (selectedNodeId === node.node_id ? " " + styles.outlineItemActive : "")}
                  aria-pressed={selectedNodeId === node.node_id}
                  data-testid={`desktop-outline-node-${node.node_id}`}
                  onClick={() => toggleNode(node.node_id)}
                >
                  <span className={styles.stateDot} data-state={node.projected_state || "outcome_unknown"} aria-hidden="true" />
                  <span className={styles.outlineCopy}>
                    <strong>{node.title}</strong>
                    <small>{node.kind === "plan_step" ? t("controlPlane.planStep") : t("controlPlane.task")} · {shortControlPlaneId(node.task_id || node.node_id)}</small>
                  </span>
                  <span className={styles.stateBadge} data-state={node.projected_state || "outcome_unknown"}>{stateLabel(node.projected_state)}</span>
                </button>
              ))}
            </div>
          </aside>
        )}

        <section className={styles.canvas} aria-label={t("controlPlane.dag")}>
          <div className={styles.canvasHeader}>
            <div className={styles.canvasTitle}>
              <strong>{t("controlPlane.dag")}</strong>
              <small>{nodes.length} {t("controlPlane.nodes")} · {edges.length} {t("controlPlane.edges")}</small>
            </div>
            <div className={styles.focusControls} role="group" aria-label={t("controlPlane.focusMode")}>
              {([
                ["one_hop", "controlPlane.focus.oneHop"],
                ["full_chain", "controlPlane.focus.fullChain"],
                ["all", "controlPlane.focus.showAll"],
              ] as Array<[FocusMode, MessageKey]>).map(([mode, key]) => (
                <button
                  key={mode}
                  type="button"
                  className={styles.focusButton}
                  aria-pressed={focusMode === mode}
                  onClick={() => setFocusMode(mode)}
                >
                  {t(key)}
                </button>
              ))}
            </div>
          </div>
          <div className={styles.legend} aria-label={t("controlPlane.legend")}>
            <span className={styles.legendItem}><i className={styles.legendSelected} aria-hidden="true" />{t("controlPlane.legend.selected")}</span>
            <span className={styles.legendItem}><i className={styles.legendUpstream} aria-hidden="true" />{t("controlPlane.legend.upstream")}</span>
            <span className={styles.legendItem}><i className={styles.legendDownstream} aria-hidden="true" />{t("controlPlane.legend.downstream")}</span>
            <span className={styles.legendItem}><i className={styles.legendDimmed} aria-hidden="true" />{t("controlPlane.legend.unrelated")}</span>
            <span className={styles.legendDivider} aria-hidden="true" />
            {CONTROL_PLANE_STATES.map((state) => (
              <span key={state} className={styles.legendItem}>
                <i className={styles.legendState} data-state={state} aria-hidden="true" />
                {stateLabel(state)}
              </span>
            ))}
          </div>
          <div className={styles.dagScroll}>
            {!goalDetail && goalAvailability === "loading" && <div className={styles.emptyState}>{t("controlPlane.loading")}</div>}
            {!goalDetail && goalAvailability === "denied" && <div className={styles.emptyState}>{t("controlPlane.denied")}</div>}
            {goalDetail && !nodes.length && <div className={styles.emptyState}>{t("controlPlane.noTasks")}</div>}
            {!!nodes.length && (
              <div className={styles.dagColumns}>
                {graph.columns.map((column, index) => (
                  <div className={styles.dagColumn} key={index} data-stage={index}>
                    <div className={styles.dagColumnHeader}>{t("controlPlane.stage")} {index + 1}</div>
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
                          data-testid={`desktop-dag-node-${node.node_id}`}
                          data-state={node.projected_state || "outcome_unknown"}
                          data-focus-role={role}
                          aria-pressed={selectedNodeId === node.node_id}
                          onClick={() => toggleNode(node.node_id)}
                        >
                          <span className={styles.nodeStateLabel} data-state={node.projected_state || "outcome_unknown"}>{stateLabel(node.projected_state)}</span>
                          <strong>{node.title}</strong>
                          <span className={styles.nodeMeta}>{node.kind === "plan_step" ? t("controlPlane.planStep") : t("controlPlane.task")} · {shortControlPlaneId(node.task_id || node.node_id)}</span>
                          {node.pending_approval_count > 0 && (
                            <span className={styles.nodeApprovalBadge}>{t("controlPlane.pendingApprovals")} {node.pending_approval_count}</span>
                          )}
                          {node.assignee_agent_id && <span className={styles.nodeMeta}>{shortControlPlaneId(node.assignee_agent_id, 24)}</span>}
                        </button>
                      );
                    })}
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        <aside className={styles.inspector} aria-label={t("controlPlane.inspector")}>
          <div className={styles.inspectorTabs} role="tablist" aria-label={t("controlPlane.inspector")}>
            {([
              ["worktree", "controlPlane.tab.worktree", <FolderGit2 key="worktree" size={14} />],
              ["live_run", "controlPlane.tab.liveRun", <Activity key="live_run" size={14} />],
              ["evidence", "controlPlane.tab.evidence", <FileText key="evidence" size={14} />],
              ["budget", "controlPlane.tab.budget", <Wallet key="budget" size={14} />],
            ] as Array<[InspectorTab, MessageKey, React.ReactNode]>).map(([id, key, icon]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={inspectorTab === id}
                className={styles.inspectorTab + (inspectorTab === id ? " " + styles.inspectorTabActive : "")}
                onClick={() => setInspectorTab(id)}
              >
                {icon}
                {t(key)}
              </button>
            ))}
          </div>
          <div className={styles.inspectorBody} role="tabpanel">
            <div className={styles.inspectorSummary}>
              {selectedNode ? (
                <>
                  <strong>{selectedNode.title}</strong>
                  <span className={styles.stateBadge} data-state={selectedNode.projected_state || "outcome_unknown"}>{stateLabel(selectedNode.projected_state)}</span>
                </>
              ) : (
                <span className={styles.muted}>{t("controlPlane.selectNode")}</span>
              )}
            </div>
            {inspectorTab === "worktree" && (
              <WorktreeInspector
                t={t}
                leaseStateLabel={leaseStateLabel}
                selectedNode={selectedNode}
                taskDetail={taskDetail}
                goalDetail={goalDetail}
              />
            )}
            {inspectorTab === "live_run" && (
              <LiveRunInspector
                t={t}
                stateLabel={stateLabel}
                attemptStateLabel={attemptStateLabel}
                selectedNode={selectedNode}
                taskDetail={taskDetail}
                goalDetail={goalDetail}
              />
            )}
            {inspectorTab === "evidence" && (
              <EvidenceInspector
                t={t}
                verdictLabel={verdictLabel}
                completenessLabel={completenessLabel}
                reviewerLabel={reviewerLabel}
                selectedNode={selectedNode}
                taskDetail={taskDetail}
                goalDetail={goalDetail}
              />
            )}
            {inspectorTab === "budget" && (
              <BudgetInspector
                t={t}
                scopeLabel={scopeLabel}
                budgetStatusLabel={budgetStatusLabel}
                taskDetail={taskDetail}
                watermarks={watermarks}
              />
            )}
          </div>
        </aside>
      </div>
    </section>
  );
}

type TFunction = (key: MessageKey, params?: Record<string, string | number>) => string;

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className={styles.field}>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function WorktreeInspector({
  t,
  leaseStateLabel,
  selectedNode,
  taskDetail,
  goalDetail,
}: {
  t: TFunction;
  leaseStateLabel: (state: string | null | undefined) => string;
  selectedNode: TaskDagNode | null;
  taskDetail: ControlPlaneTaskDetail | null;
  goalDetail: ControlPlaneGoalDetail | null;
}) {
  const nodeLeases = selectedNode?.leases ?? [];
  const taskLeases = taskDetail?.worktree_leases ?? [];
  const fallback = goalDetail?.worktree_leases ?? [];
  const leases: TaskWorktreeLease[] = nodeLeases.length
    ? nodeLeases
    : taskLeases.length
      ? taskLeases
      : selectedNode?.task_id
        ? fallback.filter((lease) => lease.task_id === selectedNode.task_id)
        : fallback;
  if (!leases.length) return <div className={styles.emptyState}>{t("controlPlane.noLease")}</div>;
  return (
    <div className={styles.cardList}>
      {leases.map((lease) => (
        <section key={lease.lease_id} className={styles.detailCard}>
          <header className={styles.detailCardHeader}>
            <strong>{leaseStateLabel(lease.state)}</strong>
            <span className={styles.liveTag} data-live={String(Boolean(lease.live))}>{lease.live ? t("controlPlane.live") : t("controlPlane.idle")}</span>
          </header>
          <dl className={styles.fieldList}>
            <Field label={t("controlPlane.leaseId")}><code>{lease.lease_id}</code></Field>
            <Field label={t("controlPlane.taskId")}><code>{lease.task_id}</code></Field>
            <Field label={t("controlPlane.attemptId")}><code>{lease.attempt_id}</code></Field>
            <Field label={t("controlPlane.worktreeProject")}><code>{lease.worktree_project_id}</code></Field>
            <Field label={t("controlPlane.rootFingerprint")}><code>{lease.worktree_root_fingerprint}</code></Field>
            {lease.worktree_path && <Field label={t("controlPlane.worktreePath")}><code>{lease.worktree_path}</code></Field>}
            {lease.source_project_id && <Field label={t("controlPlane.sourceProject")}><code>{lease.source_project_id}</code></Field>}
            <Field label={t("controlPlane.fence")}><code>{lease.attempt_fence}</code></Field>
            <Field label={t("controlPlane.updated")}>{absoluteTime(lease.updated_at_unix_ms)}</Field>
          </dl>
        </section>
      ))}
    </div>
  );
}

function LiveRunInspector({
  t,
  stateLabel,
  attemptStateLabel,
  selectedNode,
  taskDetail,
  goalDetail,
}: {
  t: TFunction;
  stateLabel: (state: string | null | undefined) => string;
  attemptStateLabel: (state: string | null | undefined) => string;
  selectedNode: TaskDagNode | null;
  taskDetail: ControlPlaneTaskDetail | null;
  goalDetail: ControlPlaneGoalDetail | null;
}) {
  const attempts: TaskAttempt[] = taskDetail?.attempts?.length
    ? taskDetail.attempts
    : selectedNode?.attempts ?? (selectedNode?.latest_attempt ? [selectedNode.latest_attempt] : []);
  const transitions = taskDetail?.transitions?.length ? taskDetail.transitions : goalDetail?.recent_transitions ?? [];
  return (
    <div className={styles.cardList}>
      <section className={styles.detailCard}>
        <h3>{t("controlPlane.attempts")}</h3>
        {!attempts.length && <div className={styles.emptyState}>{t("controlPlane.noAttempts")}</div>}
        {attempts.map((attempt) => (
          <div key={attempt.attempt_id} className={styles.nestedCard}>
            <dl className={styles.fieldList}>
              <Field label={t("controlPlane.attemptId")}><code>{attempt.attempt_id}</code></Field>
              <Field label={t("controlPlane.state")}>{attemptStateLabel(attempt.state)}</Field>
              <Field label={t("controlPlane.attemptNumber")}>{attempt.attempt_number}</Field>
              <Field label={t("controlPlane.assignee")}><code>{attempt.assignee_agent_id}</code></Field>
              <Field label={t("controlPlane.leaseExpires")}>{absoluteTime(attempt.lease_expires_at_unix_ms)}</Field>
              <Field label={t("controlPlane.leaseActive")}>{attempt.lease_active ? t("controlPlane.yes") : t("controlPlane.no")}</Field>
              {attempt.terminal_result && <Field label={t("controlPlane.terminalResult")}>{attempt.terminal_result}</Field>}
              {attempt.terminal_reason && <Field label={t("controlPlane.terminalReason")}>{attempt.terminal_reason}</Field>}
            </dl>
          </div>
        ))}
      </section>
      <section className={styles.detailCard}>
        <h3>{t("controlPlane.recentTransitions")}</h3>
        {!transitions.length && <div className={styles.emptyState}>{t("controlPlane.noTransitions")}</div>}
        {!!transitions.length && (
          <table className={styles.transitionTable}>
            <thead>
              <tr>
                <th>{t("controlPlane.from")}</th>
                <th>{t("controlPlane.to")}</th>
                <th>{t("controlPlane.actor")}</th>
                <th>{t("controlPlane.created")}</th>
              </tr>
            </thead>
            <tbody>
              {transitions.slice(0, 16).map((transition) => (
                <tr key={`${transition.transition_id}-${transition.task_id}`}>
                  <td>{transition.from_state ? stateLabel(transition.from_state) : "—"}</td>
                  <td>{stateLabel(transition.to_state)}</td>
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
  verdictLabel,
  completenessLabel,
  reviewerLabel,
  selectedNode,
  taskDetail,
  goalDetail,
}: {
  t: TFunction;
  verdictLabel: (value: string | null | undefined) => string;
  completenessLabel: (value: string | null | undefined) => string;
  reviewerLabel: (value: string | null | undefined) => string;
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
  if (!evidence.length) return <div className={styles.emptyState}>{t("controlPlane.noEvidence")}</div>;
  return (
    <div className={styles.cardList}>
      {evidence.slice().reverse().slice(0, 4).map((row) => {
        const match = evidenceSnapshotsMatch(row);
        return (
          <section key={row.evidence_id} className={styles.detailCard} data-testid={`desktop-evidence-${row.evidence_id}`}>
            <header className={styles.detailCardHeader}>
              <strong>{verdictLabel(row.verdict)}</strong>
              <span className={match ? styles.hashMatch : styles.hashMismatch} data-testid="desktop-snapshot-hash-status" data-match={String(match)}>
                {t(match ? "controlPlane.snapshotMatch" : "controlPlane.snapshotDiffer")}
              </span>
            </header>
            <dl className={styles.fieldList}>
              <Field label={t("controlPlane.evidenceId")}><code>{row.evidence_id}</code></Field>
              <Field label={t("controlPlane.completeness")}>{completenessLabel(row.completeness)}</Field>
              <Field label={t("controlPlane.ignoredPolicy")}><code>{row.ignored_policy}</code></Field>
              <Field label={t("controlPlane.snapshotAlgorithm")}><code>{row.snapshot_algorithm}</code></Field>
              <Field label={t("controlPlane.runner")}><code>{row.runner_id}</code></Field>
              <Field label={t("controlPlane.reviewer")}>{row.reviewer_agent_id ? <code>{row.reviewer_agent_id}</code> : "—"}</Field>
              <Field label={t("controlPlane.reviewerVerdict")}>{reviewerLabel(row.reviewer_verdict)}</Field>
              <Field label={t("controlPlane.preTreeSnapshot")}><code className={styles.hashValue}>{row.pre_tree_snapshot_sha256}</code></Field>
              <Field label={t("controlPlane.postTreeSnapshot")}><code className={styles.hashValue}>{row.post_tree_snapshot_sha256}</code></Field>
              <Field label={t("controlPlane.liveTreeSnapshot")}><code className={styles.hashValue}>{row.live_tree_snapshot_sha256 || "—"}</code></Field>
              <Field label={t("controlPlane.preHead")}><code className={styles.hashValue}>{row.pre_head_sha}</code></Field>
              <Field label={t("controlPlane.postHead")}><code className={styles.hashValue}>{row.post_head_sha}</code></Field>
              <Field label={t("controlPlane.liveHead")}><code className={styles.hashValue}>{row.live_head_sha || "—"}</code></Field>
              <Field label={t("controlPlane.created")}>{absoluteTime(row.created_at_unix_ms)}</Field>
            </dl>
          </section>
        );
      })}
    </div>
  );
}

function BudgetInspector({
  t,
  scopeLabel,
  budgetStatusLabel,
  taskDetail,
  watermarks,
}: {
  t: TFunction;
  scopeLabel: (value: string | null | undefined) => string;
  budgetStatusLabel: (value: string | null | undefined) => string;
  taskDetail: ControlPlaneTaskDetail | null;
  watermarks: BudgetRunWatermark[];
}) {
  const budgets: TaskBudget[] = taskDetail?.budgets ?? [];
  const visible = taskDetail?.budget_watermarks?.length ? taskDetail.budget_watermarks : watermarks;
  const micros = sumWatermarkMicros(visible);
  return (
    <div className={styles.cardList}>
      <section className={styles.detailCard}>
        <h3>{t("controlPlane.budgetWatermarks")}</h3>
        <dl className={styles.fieldList}>
          <Field label={t("controlPlane.totalWatermarkedCost")}><strong data-testid="desktop-inspector-total-micros">{formatMicroUsd(micros)}</strong></Field>
          <Field label={t("controlPlane.watermarks")}>{visible.length}</Field>
        </dl>
        {!visible.length && <div className={styles.emptyState}>{t("controlPlane.noBudgetWatermarks")}</div>}
        {visible.map((watermark) => (
          <div key={`${watermark.budget_id}-${watermark.run_id}`} className={styles.nestedCard}>
            <dl className={styles.fieldList}>
              <Field label={t("controlPlane.runId")}><code>{watermark.run_id}</code></Field>
              <Field label={t("controlPlane.budgetId")}><code>{watermark.budget_id}</code></Field>
              <Field label={t("controlPlane.cost")}><strong>{formatMicroUsd(watermark.cost_usd_micros, watermark.currency)}</strong></Field>
              <Field label={t("controlPlane.peakContextTokens")}>{watermark.peak_context_tokens}</Field>
              {watermark.cumulative_tokens !== undefined && <Field label={t("controlPlane.cumulativeTokens")}>{watermark.cumulative_tokens}</Field>}
              <Field label={t("controlPlane.updated")}>{absoluteTime(watermark.updated_at_unix_ms)}</Field>
            </dl>
          </div>
        ))}
      </section>
      <section className={styles.detailCard}>
        <h3>{t("controlPlane.budgetCaps")}</h3>
        {!budgets.length && <div className={styles.emptyState}>{t("controlPlane.noBudgets")}</div>}
        {budgets.map((budget) => (
          <div key={budget.budget_id} className={styles.nestedCard}>
            <dl className={styles.fieldList}>
              <Field label={t("controlPlane.budgetId")}><code>{budget.budget_id}</code></Field>
              <Field label={t("controlPlane.scope")}>{scopeLabel(budget.scope_kind)} · <code>{budget.scope_id}</code></Field>
              <Field label={t("controlPlane.status")}>{budgetStatusLabel(budget.status)}</Field>
              <Field label={t("controlPlane.maxCost")}>{budget.max_cost_usd_micros == null ? "—" : formatMicroUsd(budget.max_cost_usd_micros, budget.currency)}</Field>
              <Field label={t("controlPlane.usedCost")}><strong>{formatMicroUsd(budget.used_cost_usd_micros, budget.currency)}</strong></Field>
              <Field label={t("controlPlane.maxTokens")}>{budget.max_tokens_total ?? "—"}</Field>
              <Field label={t("controlPlane.usedTokens")}>{budget.used_tokens_total}</Field>
              <Field label={t("controlPlane.maxWallTime")}>{budget.max_wall_time_secs == null ? "—" : `${budget.max_wall_time_secs}s`}</Field>
              <Field label={t("controlPlane.usedWallTime")}>{`${budget.used_wall_time_secs}s`}</Field>
              <Field label={t("controlPlane.maxToolCalls")}>{budget.max_tool_calls ?? "—"}</Field>
              <Field label={t("controlPlane.usedToolCalls")}>{budget.used_tool_calls}</Field>
              <Field label={t("controlPlane.maxArtifactBytes")}>{budget.max_artifact_bytes ?? "—"}</Field>
              <Field label={t("controlPlane.usedArtifactBytes")}>{budget.used_artifact_bytes}</Field>
              <Field label={t("controlPlane.activeReservations")}>{budget.active_reservation_count ?? budget.active_reservations?.length ?? 0}</Field>
              {budget.pending_topup_approval_id && (
                <Field label={t("controlPlane.pendingTopup")}><code>{budget.pending_topup_approval_id}</code></Field>
              )}
            </dl>
          </div>
        ))}
      </section>
    </div>
  );
}

function absoluteTime(timestamp: number | undefined): string {
  if (!timestamp) return "—";
  const milliseconds = timestamp > 10_000_000_000 ? timestamp : timestamp * 1000;
  return new Date(milliseconds).toLocaleString();
}
