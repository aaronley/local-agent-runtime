import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { LocaleProvider, useLocale } from "../../i18n/locale";
import type { HumanApproval } from "../../models/approvals";
import {
  CONTROL_PLANE_STATES,
  formatMicroUsd,
  type ControlPlaneGoalDetail,
  type ControlPlaneOverview,
  type ControlPlaneTaskDetail,
  type TaskDagNode,
} from "../../models/controlPlane";
import { ControlPlanePanel } from "./ControlPlanePanel";
import { subscribeControlPlaneEvents } from "./control-plane-api";
import styles from "./ControlPlanePanel.module.css";

const tauri = vi.hoisted(() => ({
  isTauri: vi.fn(() => false),
  invoke: vi.fn(),
}));
vi.mock("@tauri-apps/api/core", () => ({ isTauri: tauri.isTauri, invoke: tauri.invoke }));

const goalId = "wc_goal_desktopcp01";
const taskA = "wc_task_desktopcp01";
const taskB = "wc_task_desktopcp02";
const taskC = "wc_task_desktopcp03";
const taskD = "wc_task_desktopcp04";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function makeNode(id: string, state: string, overrides: Partial<TaskDagNode> = {}): TaskDagNode {
  return {
    node_id: id,
    task_id: id,
    kind: "task",
    plan_id: "wc_plan_desktopcp01",
    goal_step_id: id,
    projected_state: state,
    title: `Node ${id}`,
    assignee_agent_id: "wc_dagent_worker01",
    task_state: "ready",
    stored_control_state: state,
    pending_approval_count: 0,
    latest_attempt: null,
    attempts: [],
    depends_on: [],
    leases: [],
    latest_verification_evidence: null,
    ...overrides,
  };
}

function makeGoal(nodes: TaskDagNode[], edges: Array<{ from: string; to: string; kind: string }>, pending = 1): ControlPlaneGoalDetail {
  return {
    principal_scoped: true,
    read_only: true,
    goal: {
      summary: {
        goal_id: goalId,
        title: "Desktop Control Plane Goal",
        lifecycle: "active",
        revision: 4,
        created_at_unix_ms: 1_790_000_000_000,
        updated_at_unix_ms: 1_790_000_100_000,
        terminal_at_unix_ms: null,
      },
      objective: "Desktop operator control plane",
      plan: { completion_conditions: ["verified"] },
    },
    control_plans: [],
    task_dag: { nodes, edges },
    worktree_leases: [],
    budget_watermarks: [
      {
        budget_id: "wc_budget_goal01",
        run_id: "wc_run_watermark01",
        peak_context_tokens: 64,
        cumulative_tokens: 200,
        cost_usd_micros: 1_234_567,
        currency: "USD",
        updated_at_unix_ms: 1_790_000_090_000,
      },
    ],
    latest_verification_evidence: [],
    recent_transitions: [],
    pending_approval_count: pending,
    generated_at_unix_ms: 1_790_000_100_000,
  };
}

function makeOverview(goal: ControlPlaneGoalDetail): ControlPlaneOverview {
  return {
    principal_scoped: true,
    read_only: true,
    items: [
      {
        resource_kind: "task",
        resource_id: taskA,
        goal_id: goalId,
        task_state: "active",
        plan_status: null,
        projected_state: "running",
        updated_at_unix_ms: 1_790_000_100_000,
      },
    ],
    pagination: { limit: 50, offset: 0, returned: 1, has_more: false, next_cursor: "50" },
    summary: {
      returned_items: 1,
      pending_approval_count: goal.pending_approval_count,
      active_worktree_lease_count: 1,
      budget_count: 1,
      generated_at_unix_ms: goal.generated_at_unix_ms,
    },
    active_worktree_leases: [],
    budget_watermarks: goal.budget_watermarks,
  };
}

function makeTaskDetail(): ControlPlaneTaskDetail {
  return {
    principal_scoped: true,
    read_only: true,
    task: {
      summary: {
        task_id: taskA,
        title: `Node ${taskA}`,
        state: "active",
        assignee_agent_id: "wc_dagent_worker01",
        created_at_unix_ms: 1_790_000_000_000,
        updated_at_unix_ms: 1_790_000_100_000,
      },
      instruction: "Desktop control-plane test",
    },
    projected_state: "running",
    control_state: "active",
    pending_approval_count: 0,
    attempts: [
      {
        attempt_id: "wc_attempt_desktopcp01",
        task_id: taskA,
        attempt_number: 2,
        assignee_agent_id: "wc_dagent_worker01",
        state: "active",
        lease_expires_at_unix_ms: 1_790_000_900_000,
        lease_active: true,
        attempt_controller_generation: 1,
        created_at_unix_ms: 1_790_000_000_000,
        started_at_unix_ms: 1_790_000_010_000,
        terminal_at_unix_ms: null,
        terminal_result: null,
        terminal_reason: null,
      },
    ],
    active_attempt_count: 1,
    worktree_leases: [
      {
        lease_id: "wc_lease_desktopcp01",
        task_id: taskA,
        attempt_id: "wc_attempt_desktopcp01",
        attempt_fence: "fence-9",
        worktree_project_id: "agent:local:desktop-worktree",
        worktree_root_fingerprint: "root-fingerprint-desktop",
        worktree_path: "/worktrees/desktop-a",
        source_project_id: "agent:local:source",
        state: "active",
        live: true,
        created_at_unix_ms: 1_790_000_000_000,
        updated_at_unix_ms: 1_790_000_100_000,
      },
    ],
    live_worktree_lease_count: 1,
    verification_evidence: [
      {
        evidence_id: "wc_evidence_desktopcp01",
        task_id: taskA,
        attempt_id: "wc_attempt_desktopcp01",
        attempt_fence: "fence-9",
        run_id: "wc_run_desktopcp01",
        lease_id: "wc_lease_desktopcp01",
        runner_id: "runner-desktop",
        snapshot_algorithm: "wc-verify-tree-v1",
        completeness: "complete",
        ignored_policy: "exclude_build_caches_only",
        pre_head_sha: "head-pre",
        post_head_sha: "head-post",
        live_head_sha: "head-pre",
        pre_tree_snapshot_sha256: "sha256-desktop-same",
        post_tree_snapshot_sha256: "sha256-desktop-same",
        live_tree_snapshot_sha256: "sha256-desktop-same",
        diff_sha256: "diff",
        verdict: "passed",
        reviewer_agent_id: "wc_dagent_reviewer02",
        reviewer_verdict: "approved",
        created_at_unix_ms: 1_790_000_080_000,
      },
    ],
    latest_verification_evidence: null,
    budgets: [
      {
        budget_id: "wc_budget_task01",
        scope_kind: "task",
        scope_id: taskA,
        attempt_id: null,
        max_concurrent_workers: 1,
        max_wall_time_secs: 600,
        max_tool_calls: 100,
        max_artifact_bytes: 10_000,
        max_tokens_total: 50_000,
        max_cost_usd_micros: 2_000_000,
        soft_warn_pct: 80,
        exhaustion_action: "await_approval",
        status: "active",
        used_concurrent_workers: 1,
        used_wall_time_secs: 30,
        used_tool_calls: 5,
        used_artifact_bytes: 512,
        used_tokens_total: 1200,
        used_cost_usd_micros: 500_000,
        currency: "USD",
        active_reservations: [],
        active_reservation_count: 0,
        run_watermarks: [],
        pending_topup_approval_id: null,
        last_topup_approval_id: null,
        created_at_unix_ms: 1_790_000_000_000,
        updated_at_unix_ms: 1_790_000_100_000,
      },
    ],
    budget_watermarks: [
      {
        budget_id: "wc_budget_task01",
        run_id: "wc_run_watermark01",
        peak_context_tokens: 64,
        cumulative_tokens: 200,
        cost_usd_micros: 1_234_567,
        currency: "USD",
        updated_at_unix_ms: 1_790_000_090_000,
      },
    ],
    transitions: [
      {
        transition_id: 3,
        task_id: taskA,
        attempt_id: "wc_attempt_desktopcp01",
        attempt_fence: "fence-9",
        from_state: "queued",
        to_state: "running",
        current_phase: "dispatch",
        evidence_id: null,
        approval_id: null,
        failure_class: null,
        recovery_action: null,
        actor: "scheduler",
        created_at_unix_ms: 1_790_000_050_000,
      },
    ],
    generated_at_unix_ms: 1_790_000_100_000,
  };
}

function mainGoal(): ControlPlaneGoalDetail {
  return makeGoal(
    [
      makeNode(taskA, "running", {
        leases: [
          {
            lease_id: "wc_lease_desktopcp01",
            task_id: taskA,
            attempt_id: "wc_attempt_desktopcp01",
            attempt_fence: "fence-9",
            worktree_project_id: "agent:local:desktop-worktree",
            worktree_root_fingerprint: "root-fingerprint-desktop",
            worktree_path: "/worktrees/desktop-a",
            source_project_id: "agent:local:source",
            state: "active",
            live: true,
            created_at_unix_ms: 1_790_000_000_000,
            updated_at_unix_ms: 1_790_000_100_000,
          },
        ],
      }),
      makeNode(taskB, "queued"),
      makeNode(taskC, "awaiting_approval", { pending_approval_count: 1 }),
      makeNode(taskD, "completed"),
    ],
    [
      { from: taskA, to: taskB, kind: "finish_to_start" },
      { from: taskB, to: taskC, kind: "finish_to_start" },
    ],
  );
}

const pendingApprovals: HumanApproval[] = [
  {
    approval_id: "wc_appr_plan01",
    status: "pending",
    requester_principal: "agent_token:worker",
    project: "desktop-demo",
    tool_name: "submit_control_plan",
    risk_class: "external_account_write",
    action_summary: "Approve control plan",
    created_at: 100,
    expires_at: 4_000_000_000,
    approval_origin: "plan_approval",
    control_plan_id: "wc_plan_desktopcp01",
    origin_binding_redacted: { approval_origin: "plan_approval", plan_id: "wc_plan_desktopcp01", goal_revision: "4" },
  },
  {
    approval_id: "wc_appr_acp01",
    status: "pending",
    requester_principal: "agent_token:worker",
    project: "desktop-demo",
    tool_name: "acp_permission",
    risk_class: "sensitive_data_access",
    action_summary: "ACP permission request",
    created_at: 100,
    expires_at: 4_000_000_000,
    approval_origin: "acp_permission",
    agent_task_id: taskA,
    origin_binding_redacted: { approval_origin: "acp_permission", run_id: "wc_run_acp01", option_id: "allow_once" },
  },
  {
    approval_id: "wc_appr_budget01",
    status: "pending",
    requester_principal: "agent_token:worker",
    project: "desktop-demo",
    tool_name: "request_budget_topup",
    risk_class: "external_account_write",
    action_summary: "Increase task budget",
    created_at: 100,
    expires_at: 4_000_000_000,
    approval_origin: "budget_topup",
    origin_binding_redacted: { approval_origin: "budget_topup", budget_id: "wc_budget_task01", cap_delta: "5000000" },
  },
];

function makeSseController(initial = ": heartbeat\n\n") {
  const encoder = new TextEncoder();
  let push: ((chunk: string) => void) | null = null;
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      push = (chunk) => controller.enqueue(encoder.encode(chunk));
      if (initial) controller.enqueue(encoder.encode(initial));
    },
    cancel() {
      cancelled = true;
    },
  });
  return { stream, push: (chunk: string) => push?.(chunk), wasCancelled: () => cancelled };
}

function setupFetch(options: {
  goal?: ControlPlaneGoalDetail;
  task?: ControlPlaneTaskDetail;
  approvals?: HumanApproval[];
  sse?: ReadableStream<Uint8Array>;
  onDecision?: (url: string) => void;
} = {}) {
  const goal = options.goal ?? mainGoal();
  const overview = makeOverview(goal);
  const task = options.task ?? makeTaskDetail();
  const approvals = options.approvals ?? pendingApprovals;
  const sse = options.sse ?? makeSseController().stream;
  const calls: Array<{ url: string; init?: RequestInit }> = [];
  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init });
    if (url.endsWith("/api/admin/approvals?status=pending")) return jsonResponse(approvals);
    if (url.includes("/api/admin/approvals/") && /\/(approve|deny|revoke)$/.test(url)) {
      options.onDecision?.(url);
      const id = url.split("/").slice(-2)[0];
      const found = approvals.find((row) => row.approval_id === id) ?? approvals[0];
      return jsonResponse({ ...found, status: "approved" });
    }
    if (url.includes("/api/runtime-console/control-plane/overview")) return jsonResponse(overview);
    if (url.includes("/api/runtime-console/control-plane/goals/")) return jsonResponse(goal);
    if (url.includes("/api/runtime-console/control-plane/tasks/")) return jsonResponse(task);
    if (url.endsWith("/api/runtime-console/events")) {
      return new Response(sse, { status: 200, headers: { "Content-Type": "text/event-stream" } });
    }
    return jsonResponse({ error: "unexpected" }, 404);
  });
  return { fetchImpl, calls, goal, overview, task };
}

function LocaleSwitch() {
  const { setLocale } = useLocale();
  return <button type="button" onClick={() => setLocale("zh-CN")}>switch-to-zh</button>;
}

function renderPanel(ui: React.ReactNode) {
  return render(<LocaleProvider>{ui}</LocaleProvider>);
}

afterEach(() => {
  vi.unstubAllGlobals();
  tauri.isTauri.mockReturnValue(false);
  tauri.invoke.mockReset();
});

describe("ControlPlanePanel", () => {
  it("renders all 12 canonical states in English and switches to Chinese", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const nodes = CONTROL_PLANE_STATES.map((state, index) => makeNode(`node-${index}`, state));
    const goal = makeGoal(nodes, [], 0);
    const { fetchImpl } = setupFetch({ goal, approvals: [] });
    renderPanel(
      <>
        <LocaleSwitch />
        <ControlPlanePanel baseUrl="http://127.0.0.1:8080" runtimeToken="wc_pat_runtime_test" operatorToken="wc_op_test" fetchImpl={fetchImpl} pollIntervalMs={0} />
      </>,
    );
    const legend = await screen.findByLabelText("Legend");
    for (const label of ["Completed", "Running", "Verifying", "Awaiting Approval", "Awaiting Input", "Queued", "Approved", "Planned", "Draft", "Outcome Unknown", "Failed", "Cancelled"]) {
      expect(within(legend).getByText(label)).toBeTruthy();
    }
    expect(screen.getByRole("heading", { name: "Control Plane" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "switch-to-zh" }));
    const chineseLegend = await screen.findByLabelText("图例");
    for (const label of ["已完成", "运行中", "校验中", "等待审批", "等待输入", "排队中", "已批准", "已规划", "草稿", "结果未知", "失败", "已取消"]) {
      expect(within(chineseLegend).getByText(label)).toBeTruthy();
    }
    expect(screen.getByRole("heading", { name: "控制面" })).toBeTruthy();
    expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["工作树", "实时运行", "校验快照", "预算水位"]);
  });

  it("highlights DAG 1-hop and full-chain upstream/downstream nodes and toggles the outline", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const { fetchImpl } = setupFetch({ approvals: [] });
    renderPanel(<ControlPlanePanel baseUrl="http://127.0.0.1:8080" runtimeToken="wc_pat_runtime_test" operatorToken="wc_op_test" fetchImpl={fetchImpl} pollIntervalMs={0} />);
    const nodeA = await screen.findByTestId(`desktop-dag-node-${taskA}`);
    expect(screen.getByLabelText("Task outline")).toBeTruthy();
    fireEvent.click(nodeA);
    expect(nodeA.getAttribute("data-focus-role")).toBe("selected");
    expect(nodeA.className).toContain(styles.nodeSelected);
    expect(screen.getByTestId(`desktop-dag-node-${taskB}`).className).toContain(styles.nodeDownstream);
    expect(screen.getByTestId(`desktop-dag-node-${taskC}`).className).toContain(styles.nodeDownstream);
    expect(screen.getByTestId(`desktop-dag-node-${taskD}`).className).toContain(styles.nodeDimmed);

    fireEvent.click(screen.getByRole("button", { name: "1-Hop" }));
    expect(screen.getByTestId(`desktop-dag-node-${taskB}`).getAttribute("data-focus-role")).toBe("downstream");
    expect(screen.getByTestId(`desktop-dag-node-${taskC}`).getAttribute("data-focus-role")).toBe("dimmed");

    fireEvent.click(screen.getByTestId(`desktop-dag-node-${taskC}`));
    expect(screen.getByTestId(`desktop-dag-node-${taskC}`).className).toContain(styles.nodeSelected);
    expect(screen.getByTestId(`desktop-dag-node-${taskB}`).className).toContain(styles.nodeUpstream);
    expect(screen.getByTestId(`desktop-dag-node-${taskA}`).getAttribute("data-focus-role")).toBe("dimmed");

    fireEvent.click(screen.getByRole("button", { name: "Full Chain" }));
    expect(screen.getByTestId(`desktop-dag-node-${taskA}`).className).toContain(styles.nodeUpstream);
    fireEvent.click(screen.getByRole("button", { name: "Show All" }));
    expect(screen.getByTestId(`desktop-dag-node-${taskA}`).getAttribute("data-focus-role")).toBe("neutral");
    expect(screen.getByTestId(`desktop-dag-node-${taskD}`).className).not.toContain(styles.nodeDimmed);

    fireEvent.click(screen.getByRole("button", { name: "Hide outline" }));
    expect(screen.queryByLabelText("Task outline")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show outline" }));
    expect(screen.getByLabelText("Task outline")).toBeTruthy();
  });

  it("shows the four inspector tabs with lease, live run, evidence hashes, and exact micro-USD budgets", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const { fetchImpl } = setupFetch({ approvals: [] });
    renderPanel(<ControlPlanePanel baseUrl="http://127.0.0.1:8080" runtimeToken="wc_pat_runtime_test" operatorToken="wc_op_test" fetchImpl={fetchImpl} pollIntervalMs={0} />);
    const nodeA = await screen.findByTestId(`desktop-dag-node-${taskA}`);
    fireEvent.click(nodeA);

    expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Worktree", "Live Run", "Evidence", "Budget"]);
    expect(await screen.findByText("agent:local:desktop-worktree")).toBeTruthy();
    expect(screen.getByText("root-fingerprint-desktop")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Live Run" }));
    expect(await screen.findByText("wc_attempt_desktopcp01")).toBeTruthy();
    expect(screen.getByText("scheduler")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Evidence" }));
    expect(await screen.findByText("wc_evidence_desktopcp01")).toBeTruthy();
    expect(screen.getByTestId("desktop-snapshot-hash-status").getAttribute("data-match")).toBe("true");
    expect(screen.getAllByText("sha256-desktop-same").length).toBe(3);

    fireEvent.click(screen.getByRole("tab", { name: "Budget" }));
    expect((await screen.findByTestId("desktop-inspector-total-micros")).textContent).toBe("$1.234567");
    expect(screen.getByText("$2.000000")).toBeTruthy();
    expect(screen.getByText("$0.500000")).toBeTruthy();
    expect(screen.getByText("wc_run_watermark01")).toBeTruthy();
    expect(screen.getByTestId("desktop-budget-meter").textContent).toContain("$1.234567");
    expect(formatMicroUsd(9_007_199_254_740_993n)).toBe("$9007199254.740993");
  });

  it("handles LocalOperatorSession approve, deny, and revoke inline without any allow-always action", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const decided: string[] = [];
    const { fetchImpl } = setupFetch({ onDecision: (url) => decided.push(url) });
    const onPendingCount = vi.fn();
    renderPanel(
      <ControlPlanePanel
        baseUrl="http://127.0.0.1:8080"
        runtimeToken="wc_pat_runtime_test"
        operatorToken="wc_op_test"
        fetchImpl={fetchImpl}
        pollIntervalMs={0}
        onPendingCount={onPendingCount}
      />,
    );
    const banner = await screen.findByTestId("desktop-approval-banner");
    expect(banner.textContent).toContain("LocalOperatorSession");
    expect(screen.getByText("Plan Approval")).toBeVisible();
    expect(screen.getByText("ACP Permission")).toBeVisible();
    expect(screen.getByText("Budget Top-up")).toBeVisible();
    for (const button of screen.getAllByRole("button")) {
      expect(button.textContent).not.toMatch(/allow.?always/i);
    }
    expect(onPendingCount).toHaveBeenCalledWith(3);

    const planRow = screen.getByTestId("pending-approval-wc_appr_plan01");
    fireEvent.click(within(planRow).getByRole("button", { name: "Approve Once" }));
    await waitFor(() => expect(decided).toContain("http://127.0.0.1:8080/api/admin/approvals/wc_appr_plan01/approve"));
    await waitFor(() => expect(screen.queryByTestId("pending-approval-wc_appr_plan01")).toBeNull());

    const acpRow = screen.getByTestId("pending-approval-wc_appr_acp01");
    fireEvent.click(within(acpRow).getByRole("button", { name: "Deny" }));
    await waitFor(() => expect(decided).toContain("http://127.0.0.1:8080/api/admin/approvals/wc_appr_acp01/deny"));

    const budgetRow = screen.getByTestId("pending-approval-wc_appr_budget01");
    fireEvent.click(within(budgetRow).getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(decided).toContain("http://127.0.0.1:8080/api/admin/approvals/wc_appr_budget01/revoke"));

    const approveCall = fetchImpl.mock.calls.find(([input]) => String(input).endsWith("/wc_appr_plan01/approve"));
    expect(approveCall?.[1]).toEqual(expect.objectContaining({
      method: "POST",
      headers: expect.objectContaining({
        Authorization: "Bearer wc_op_test",
        "X-WebCodex-Operator-Confirm": "1",
      }),
    }));
  });

  it("uses fetch ReadableStream SSE with zero URL tokens, refreshes on lagged, and aborts on unmount", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const sse = makeSseController();
    const { fetchImpl, calls } = setupFetch({ approvals: [], sse: sse.stream });
    const view = renderPanel(
      <ControlPlanePanel baseUrl="http://127.0.0.1:8080" runtimeToken="wc_pat_runtime_test" operatorToken="wc_op_test" fetchImpl={fetchImpl} pollIntervalMs={0} />,
    );
    await screen.findByTestId("desktop-sse-pulse");
    const eventCall = calls.find((call) => call.url.endsWith("/api/runtime-console/events"));
    expect(eventCall).toBeTruthy();
    expect(eventCall?.url).toBe("http://127.0.0.1:8080/api/runtime-console/events");
    expect(eventCall?.url).not.toContain("token");
    expect(eventCall?.url).not.toContain("?");
    expect(eventCall?.init?.method).toBe("GET");
    expect(eventCall?.init?.credentials).toBe("same-origin");
    expect((eventCall?.init?.headers as Record<string, string>).Authorization).toBe("Bearer wc_pat_runtime_test");
    expect((eventCall?.init?.headers as Record<string, string>).Authorization).not.toBe("Bearer wc_op_test");
    expect((eventCall?.init?.headers as Record<string, string>).Accept).toBe("text/event-stream");
    const signal = eventCall?.init?.signal as AbortSignal;
    expect(signal).toBeInstanceOf(AbortSignal);

    await waitFor(() => expect(screen.getByTestId("desktop-sse-pulse").getAttribute("data-status")).toBe("live"));
    await waitFor(() => expect(calls.filter((call) => call.url.includes("/control-plane/goals/")).length).toBe(1));
    const goalCalls = calls.filter((call) => call.url.includes("/control-plane/goals/")).length;
    const overviewCalls = calls.filter((call) => call.url.includes("/control-plane/overview")).length;

    act(() => {
      sse.push("id: 9\nevent: plan_state_changed\ndata: {\"type\":\"PlanStateChanged\"}\n\n");
    });
    await waitFor(() => expect(screen.getByTestId("desktop-sse-cursor").textContent).toContain("9"));
    await waitFor(() => expect(calls.filter((call) => call.url.includes("/control-plane/goals/")).length).toBeGreaterThan(goalCalls));
    await waitFor(() => expect(calls.filter((call) => call.url.includes("/control-plane/overview")).length).toBeGreaterThan(overviewCalls));
    const goalCallsAfterEvent = calls.filter((call) => call.url.includes("/control-plane/goals/")).length;
    const overviewCallsAfterEvent = calls.filter((call) => call.url.includes("/control-plane/overview")).length;

    act(() => {
      sse.push("event: lagged\ndata: {\"type\":\"lagged\"}\n\n");
    });
    await waitFor(() => expect(screen.getByTestId("desktop-sse-cursor").textContent).not.toContain("9"));
    await waitFor(() => expect(calls.filter((call) => call.url.includes("/control-plane/goals/")).length).toBeGreaterThan(goalCallsAfterEvent));
    await waitFor(() => expect(calls.filter((call) => call.url.includes("/control-plane/overview")).length).toBeGreaterThan(overviewCallsAfterEvent));

    expect(signal.aborted).toBe(false);
    view.unmount();
    expect(signal.aborted).toBe(true);
    await waitFor(() => expect(sse.wasCancelled()).toBe(true));
  });

  it("sends the Last-Event-ID header for cursor replay without URL credentials", async () => {
    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(": heartbeat\n\n"));
        controller.close();
      },
    });
    const fetchImpl = vi.fn(async () => new Response(stream, { status: 200 }));
    const controller = new AbortController();
    const frames: string[] = [];
    await subscribeControlPlaneEvents({
      baseUrl: "http://127.0.0.1:8080",
      runtimeToken: "wc_pat_runtime_test",
      lastEventId: "42",
      fetchImpl: fetchImpl as unknown as typeof fetch,
      signal: controller.signal,
      onEvent: (event) => frames.push(event.event),
    });
    expect(frames).toEqual([]);
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://127.0.0.1:8080/api/runtime-console/events");
    expect(url).not.toContain("token");
    expect(url).not.toContain("?");
    expect((init.headers as Record<string, string>)["Last-Event-ID"]).toBe("42");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer wc_pat_runtime_test");
  });

  it("never sends the operator token to runtime-console reads and keeps approval calls on operator credential", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const { fetchImpl, calls } = setupFetch();
    const view = renderPanel(
      <ControlPlanePanel
        baseUrl="http://127.0.0.1:8080"
        runtimeToken="wc_pat_runtime_test"
        operatorToken="wc_op_test"
        fetchImpl={fetchImpl}
        pollIntervalMs={0}
      />,
    );
    await screen.findByTestId("desktop-approval-banner");
    const runtimeCalls = calls.filter((call) => call.url.includes("/api/runtime-console/"));
    expect(runtimeCalls.length).toBeGreaterThan(0);
    for (const call of runtimeCalls) {
      const headers = call.init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe("Bearer wc_pat_runtime_test");
      expect(JSON.stringify(headers)).not.toContain("wc_op_test");
      expect(call.url).not.toContain("wc_op_test");
    }
    const approvalCalls = calls.filter((call) => call.url.includes("/api/admin/approvals?status=pending"));
    expect(approvalCalls.length).toBeGreaterThan(0);
    for (const call of approvalCalls) {
      const headers = call.init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe("Bearer wc_op_test");
      expect(JSON.stringify(headers)).not.toContain("wc_pat_runtime_test");
    }
    view.unmount();
  });

  it("uses the Rust workspace bridge and approval IPC in Tauri without direct runtime-console fetch or operator-token leakage", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const goal = mainGoal();
    const overview = makeOverview(goal);
    const taskDetail = makeTaskDetail();
    const queries: Array<Record<string, unknown>> = [];
    tauri.isTauri.mockReturnValue(true);
    tauri.invoke.mockImplementation(async (command: string, args: Record<string, unknown>) => {
      if (command === "workspace_query") {
        const request = args.request as Record<string, unknown>;
        queries.push(request);
        if (request.kind === "control_plane_overview") return overview;
        if (request.kind === "control_plane_goal") return goal;
        if (request.kind === "control_plane_task") return taskDetail;
        throw new Error("unexpected workspace query");
      }
      if (command === "set_desktop_locale") return undefined;
      if (command === "list_human_approvals") return pendingApprovals;
      if (command === "decide_human_approval") {
        return { ...pendingApprovals[0], status: "approved" };
      }
      throw new Error("unexpected command " + command);
    });
    const fetchImpl = vi.fn(async () => { throw new Error("direct fetch must not run in Tauri"); });
    const view = renderPanel(
      <ControlPlanePanel
        baseUrl="http://127.0.0.1:8080"
        operatorToken="wc_op_test"
        fetchImpl={fetchImpl as unknown as typeof fetch}
        pollIntervalMs={0}
      />,
    );
    await screen.findByTestId("desktop-approval-banner");
    await waitFor(() => expect(queries.some((query) => query.kind === "control_plane_goal")).toBe(true));
    expect(queries.some((query) => query.kind === "control_plane_overview")).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(screen.getByTestId("desktop-sse-pulse").getAttribute("data-status")).toBe("live");

    const planRow = screen.getByTestId("pending-approval-wc_appr_plan01");
    fireEvent.click(within(planRow).getByRole("button", { name: "Approve Once" }));
    await waitFor(() => expect(tauri.invoke).toHaveBeenCalledWith("decide_human_approval", {
      approvalId: "wc_appr_plan01",
      decision: "approve",
      reason: null,
    }));
    expect(tauri.invoke).toHaveBeenCalledWith("list_human_approvals", { status: "pending" });
    const serializedQueries = JSON.stringify(queries);
    expect(serializedQueries).not.toContain("wc_op_test");
    expect(serializedQueries).not.toContain("token");
    view.unmount();
  });

  it.each([401, 403])("stops SSE reconnecting on HTTP %s in direct mode", async (status) => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const base = setupFetch({ approvals: [] });
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith("/api/runtime-console/events")) {
        return new Response(JSON.stringify({ error: "denied" }), {
          status,
          headers: { "Content-Type": "application/json" },
        });
      }
      return base.fetchImpl(input, init);
    });
    const onUnauthorized = vi.fn();
    renderPanel(
      <ControlPlanePanel
        baseUrl="http://127.0.0.1:8080"
        runtimeToken="wc_pat_runtime_test"
        operatorToken="wc_op_test"
        fetchImpl={fetchImpl}
        pollIntervalMs={0}
        onUnauthorized={onUnauthorized}
      />,
    );
    await screen.findByTestId("desktop-sse-pulse");
    await waitFor(() => expect(screen.getByTestId("desktop-sse-pulse").getAttribute("data-status")).toBe("error"));
    const eventCalls = () => fetchImpl.mock.calls.filter(([input]) => String(input).endsWith("/api/runtime-console/events")).length;
    await waitFor(() => expect(eventCalls()).toBe(1));
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(eventCalls()).toBe(1);
    expect(onUnauthorized).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
  });
});
