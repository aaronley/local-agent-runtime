import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { RuntimeV2Client } from "../api/client.js";
import { parseSSEStream } from "../api/controlPlane.js";
import {
  CONTROL_PLANE_STATE_LABELS,
  CONTROL_PLANE_STATES,
  formatMicroUsd,
  type ControlPlaneGoalDetail,
  type ControlPlaneOverview,
  type ControlPlaneTaskDetail,
  type TaskDagNode,
} from "../model/controlPlane.js";
import { ControlPlaneWorkbench } from "./ControlPlaneWorkbench.js";
import styles from "./ControlPlaneWorkbench.module.css";

const goalId = "wc_goal_controlplane01";
const taskA = "wc_task_controlplane01";
const taskB = "wc_task_controlplane02";
const taskC = "wc_task_controlplane03";
const taskD = "wc_task_controlplane04";

function response<T>(data: T) {
  return { ok: true, status: 200, data };
}

function makeNode(id: string, state: string, overrides: Partial<TaskDagNode> = {}): TaskDagNode {
  return {
    node_id: id,
    task_id: id,
    kind: "task",
    plan_id: "wc_plan_controlplane01",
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

function makeGoal(nodes: TaskDagNode[], edges: Array<{ from: string; to: string; kind: string }>): ControlPlaneGoalDetail {
  return {
    principal_scoped: true,
    read_only: true,
    goal: {
      summary: {
        goal_id: goalId,
        title: "Control Plane Goal",
        lifecycle: "active",
        revision: 3,
        created_at_unix_ms: 1_790_000_000_000,
        updated_at_unix_ms: 1_790_000_100_000,
        terminal_at_unix_ms: null,
      },
      objective: "Verify control-plane UI",
      plan: { completion_conditions: ["all tasks verified"] },
    },
    control_plans: [
      {
        plan_id: "wc_plan_controlplane01",
        goal_id: goalId,
        goal_revision: 3,
        approval_status: "approved",
        plan_spec_sha256: "a".repeat(64),
        project_bindings: [],
        projected_state: "approved",
        spec: { steps: [] },
      },
    ],
    task_dag: { nodes, edges },
    worktree_leases: [],
    budget_watermarks: [
      {
        budget_id: "wc_budget_goal01",
        run_id: "wc_run_watermark01",
        peak_context_tokens: 42,
        cumulative_tokens: 120,
        cost_usd_micros: 1_234_567,
        currency: "USD",
        updated_at_unix_ms: 1_790_000_090_000,
      },
    ],
    latest_verification_evidence: [],
    recent_transitions: [],
    pending_approval_count: 1,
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
      instruction: "Run control-plane UI tests",
    },
    projected_state: "running",
    control_state: "active",
    pending_approval_count: 1,
    attempts: [
      {
        attempt_id: "wc_attempt_controlplane01",
        task_id: taskA,
        attempt_number: 1,
        assignee_agent_id: "wc_dagent_worker01",
        state: "active",
        lease_expires_at_unix_ms: 1_790_000_900_000,
        lease_active: true,
        attempt_controller_generation: 2,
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
        lease_id: "wc_lease_controlplane01",
        task_id: taskA,
        attempt_id: "wc_attempt_controlplane01",
        attempt_fence: "fence-1",
        worktree_project_id: "agent:local:worktree-1",
        worktree_root_fingerprint: "root-fingerprint-1",
        worktree_path: "/worktrees/task-a",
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
        evidence_id: "wc_evidence_controlplane01",
        task_id: taskA,
        attempt_id: "wc_attempt_controlplane01",
        attempt_fence: "fence-1",
        run_id: "wc_run_controlplane01",
        lease_id: "wc_lease_controlplane01",
        runner_id: "runner-local",
        snapshot_algorithm: "wc-verify-tree-v1",
        completeness: "complete",
        ignored_policy: "exclude_build_caches_only",
        pre_head_sha: "head-aaaaaaaa",
        post_head_sha: "head-aaaaaaaa",
        live_head_sha: "head-aaaaaaaa",
        pre_tree_snapshot_sha256: "sha256-same-snapshot",
        post_tree_snapshot_sha256: "sha256-same-snapshot",
        live_tree_snapshot_sha256: "sha256-same-snapshot",
        diff_sha256: "diff-sha",
        verdict: "passed",
        reviewer_agent_id: "wc_dagent_reviewer01",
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
        peak_context_tokens: 42,
        cumulative_tokens: 120,
        cost_usd_micros: 1_234_567,
        currency: "USD",
        updated_at_unix_ms: 1_790_000_090_000,
      },
    ],
    transitions: [
      {
        transition_id: 7,
        task_id: taskA,
        attempt_id: "wc_attempt_controlplane01",
        attempt_fence: "fence-1",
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

function makeClient(goal: ControlPlaneGoalDetail, taskDetail: ControlPlaneTaskDetail = makeTaskDetail()) {
  const overview = makeOverview(goal);
  const get = vi.fn(async (path: string) => {
    if (path.startsWith("control-plane/overview")) return response(overview);
    if (path.startsWith(`control-plane/goals/${goalId}`)) return response(goal);
    if (path.startsWith(`control-plane/tasks/${taskA}`)) return response(taskDetail);
    return { ok: false, status: 404, data: null };
  });
  return {
    client: {
      get,
      getToken: () => "wc_console_test_token",
    } as unknown as RuntimeV2Client,
    get,
    overview,
  };
}

function mainGoal(): ControlPlaneGoalDetail {
  const nodes = [
    makeNode(taskA, "running", {
      leases: [
        {
          lease_id: "wc_lease_controlplane01",
          task_id: taskA,
          attempt_id: "wc_attempt_controlplane01",
          attempt_fence: "fence-1",
          worktree_project_id: "agent:local:worktree-1",
          worktree_root_fingerprint: "root-fingerprint-1",
          worktree_path: "/worktrees/task-a",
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
  ];
  return makeGoal(nodes, [
    { from: taskA, to: taskB, kind: "finish_to_start" },
    { from: taskB, to: taskC, kind: "finish_to_start" },
  ]);
}

function makeSseStream(frames: string, options: { keepOpen?: boolean } = {}) {
  const encoder = new TextEncoder();
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(encoder.encode(frames));
      if (!options.keepOpen) controller.close();
    },
    cancel() {
      cancelled = true;
    },
  });
  return { stream, wasCancelled: () => cancelled };
}

function validSseFetch(frames = ": heartbeat\n\n") {
  const stream = makeSseStream(frames, { keepOpen: true });
  return vi.fn(async () => new Response(stream.stream, {
    status: 200,
    headers: { "Content-Type": "text/event-stream" },
  }));
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("ControlPlaneWorkbench", () => {
  it("renders all 12 canonical states in English and Chinese", async () => {
    const nodes = CONTROL_PLANE_STATES.map((state, index) => makeNode(`node-${index}`, state));
    const goal = makeGoal(nodes, []);
    const { client } = makeClient(goal);
    const fetchImpl = validSseFetch() as unknown as typeof fetch;

    const view = render(
      <ControlPlaneWorkbench client={client} language="en" fetchImpl={fetchImpl} />,
    );
    const englishLegend = await screen.findByLabelText("Legend");
    for (const state of CONTROL_PLANE_STATES) {
      expect(within(englishLegend).getByText(CONTROL_PLANE_STATE_LABELS[state])).toBeTruthy();
    }
    expect(screen.getAllByText("Awaiting Approval").length).toBeGreaterThan(0);

    view.rerender(<ControlPlaneWorkbench client={client} language="zh-CN" fetchImpl={fetchImpl} />);
    const chineseLegend = await screen.findByLabelText("图例");
    for (const label of ["已完成", "运行中", "校验中", "等待审批", "等待输入", "排队中", "已批准", "已规划", "草稿", "结果未知", "失败", "已取消"]) {
      expect(within(chineseLegend).getByText(label)).toBeTruthy();
    }
    expect(screen.getByRole("heading", { name: "控制面" })).toBeTruthy();
    expect(screen.getAllByText("等待审批").length).toBeGreaterThan(0);
  });

  it("focuses DAG nodes with 1-hop, full-chain, and show-all semantics", async () => {
    const goal = mainGoal();
    const { client } = makeClient(goal);
    const fetchImpl = validSseFetch() as unknown as typeof fetch;

    render(<ControlPlaneWorkbench client={client} language="en" fetchImpl={fetchImpl} />);
    const nodeA = await screen.findByTestId(`dag-node-${taskA}`);
    fireEvent.click(nodeA);
    const nodeB = screen.getByTestId(`dag-node-${taskB}`);
    const nodeC = screen.getByTestId(`dag-node-${taskC}`);
    const nodeD = screen.getByTestId(`dag-node-${taskD}`);

    expect(nodeA.getAttribute("data-focus-role")).toBe("selected");
    expect(nodeA.className).toContain(styles.nodeSelected);
    expect(nodeB.getAttribute("data-focus-role")).toBe("downstream");
    expect(nodeC.getAttribute("data-focus-role")).toBe("downstream");
    expect(nodeC.className).toContain(styles.nodeDownstream);
    expect(nodeD.getAttribute("data-focus-role")).toBe("dimmed");
    expect(nodeD.className).toContain(styles.nodeDimmed);

    fireEvent.click(screen.getByRole("button", { name: "1-Hop" }));
    expect(screen.getByTestId(`dag-node-${taskB}`).getAttribute("data-focus-role")).toBe("downstream");
    expect(screen.getByTestId(`dag-node-${taskC}`).getAttribute("data-focus-role")).toBe("dimmed");
    expect(screen.getByTestId(`dag-node-${taskC}`).className).toContain(styles.nodeDimmed);

    fireEvent.click(screen.getByTestId(`dag-node-${taskC}`));
    expect(screen.getByTestId(`dag-node-${taskC}`).getAttribute("data-focus-role")).toBe("selected");
    expect(screen.getByTestId(`dag-node-${taskB}`).getAttribute("data-focus-role")).toBe("upstream");
    expect(screen.getByTestId(`dag-node-${taskB}`).className).toContain(styles.nodeUpstream);
    expect(screen.getByTestId(`dag-node-${taskA}`).getAttribute("data-focus-role")).toBe("dimmed");

    fireEvent.click(screen.getByRole("button", { name: "Full Chain" }));
    expect(screen.getByTestId(`dag-node-${taskA}`).getAttribute("data-focus-role")).toBe("upstream");
    expect(screen.getByTestId(`dag-node-${taskA}`).className).toContain(styles.nodeUpstream);

    fireEvent.click(screen.getByRole("button", { name: "Show All" }));
    expect(screen.getByTestId(`dag-node-${taskA}`).getAttribute("data-focus-role")).toBe("neutral");
    expect(screen.getByTestId(`dag-node-${taskD}`).getAttribute("data-focus-role")).toBe("neutral");
    expect(screen.getByTestId(`dag-node-${taskD}`).className).not.toContain(styles.nodeDimmed);
    expect(screen.getByTestId(`dag-node-${taskC}`).getAttribute("data-focus-role")).toBe("selected");

    const workspace = screen.getByTestId("control-plane-workspace");
    expect(workspace.getAttribute("data-outline")).toBe("open");
    fireEvent.click(screen.getByRole("button", { name: "Hide outline" }));
    expect(workspace.getAttribute("data-outline")).toBe("closed");
    expect(screen.queryByLabelText("Task outline")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show outline" }));
    expect(workspace.getAttribute("data-outline")).toBe("open");
    expect(screen.getByLabelText("Task outline")).toBeTruthy();
  });

  it("renders the four inspector tabs with lease, live run, evidence, and exact micro-USD budget data", async () => {
    const goal = mainGoal();
    const { client } = makeClient(goal);
    const fetchImpl = validSseFetch() as unknown as typeof fetch;

    render(<ControlPlaneWorkbench client={client} language="en" fetchImpl={fetchImpl} />);
    const nodeA = await screen.findByTestId(`dag-node-${taskA}`);
    fireEvent.click(nodeA);

    const tabs = screen.getAllByRole("tab");
    expect(tabs.map((tab) => tab.textContent)).toEqual(["Worktree", "Live Run", "Snapshots", "Budget"]);
    expect(screen.getByRole("tab", { name: "Worktree" }).getAttribute("aria-selected")).toBe("true");
    expect(await screen.findByText("agent:local:worktree-1")).toBeTruthy();
    expect(screen.getByText("root-fingerprint-1")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Live Run" }));
    expect(await screen.findByText("wc_attempt_controlplane01")).toBeTruthy();
    expect(screen.getByText("scheduler")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Snapshots" }));
    expect(await screen.findByText("wc_evidence_controlplane01")).toBeTruthy();
    expect(screen.getByTestId("snapshot-hash-status").getAttribute("data-match")).toBe("true");
    expect(screen.getByText(/pre == post == live/)).toBeTruthy();
    expect(screen.getAllByText("sha256-same-snapshot").length).toBe(3);

    fireEvent.click(screen.getByRole("tab", { name: "Budget" }));
    expect((await screen.findByTestId("inspector-total-micros")).textContent).toBe("$1.234567");
    expect(screen.getByText("$2.000000")).toBeTruthy();
    expect(screen.getByText("$0.500000")).toBeTruthy();
    expect(screen.getByText("wc_run_watermark01")).toBeTruthy();
    expect(screen.getByTestId("budget-meter").textContent).toContain("$1.234567");
    expect(formatMicroUsd(9_007_199_254_740_993n)).toBe("$9007199254.740993");
  });

  it("streams events via fetch ReadableStream with no URL token, refreshes on lagged, and aborts on unmount", async () => {
    const goal = mainGoal();
    const { client, get } = makeClient(goal);
    const encoder = new TextEncoder();
    let push: ((chunk: string) => void) | null = null;
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        push = (chunk) => controller.enqueue(encoder.encode(chunk));
        controller.enqueue(encoder.encode(": heartbeat\n\n"));
      },
      cancel() {
        cancelled = true;
      },
    });
    const fetchImpl = vi.fn(async () => new Response(stream, {
      status: 200,
      headers: { "Content-Type": "text/event-stream" },
    }));

    const view = render(
      <ControlPlaneWorkbench client={client} language="en" fetchImpl={fetchImpl as unknown as typeof fetch} />,
    );
    await screen.findByTestId("control-plane-workbench");
    await waitFor(() => expect(fetchImpl).toHaveBeenCalled());
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/runtime-console/events");
    expect(url).not.toContain("token");
    expect(url).not.toContain("?");
    expect(init.method).toBe("GET");
    expect(init.credentials).toBe("same-origin");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer wc_console_test_token");
    expect((init.headers as Record<string, string>).Accept).toBe("text/event-stream");
    expect(init.signal).toBeInstanceOf(AbortSignal);

    await waitFor(() => expect(screen.getByTestId("sse-pulse").getAttribute("data-status")).toBe("live"));
    await waitFor(() => expect(get.mock.calls.filter(([path]) => path.startsWith(`control-plane/goals/${goalId}`)).length).toBe(1));
    const overviewCalls = get.mock.calls.filter(([path]) => path.startsWith("control-plane/overview")).length;
    const goalCalls = get.mock.calls.filter(([path]) => path.startsWith(`control-plane/goals/${goalId}`)).length;

    act(() => {
      push?.("id: 11\nevent: task_state_changed\ndata: {\"type\":\"TaskStateChanged\",\"state\":\"running\"}\n\n");
    });
    await waitFor(() => expect(screen.getByTestId("sse-cursor").textContent).toContain("11"));
    await waitFor(() => expect(get.mock.calls.filter(([path]) => path.startsWith("control-plane/overview")).length).toBeGreaterThan(overviewCalls));
    await waitFor(() => expect(get.mock.calls.filter(([path]) => path.startsWith(`control-plane/goals/${goalId}`)).length).toBeGreaterThan(goalCalls));
    const overviewCallsAfterEvent = get.mock.calls.filter(([path]) => path.startsWith("control-plane/overview")).length;
    const goalCallsAfterEvent = get.mock.calls.filter(([path]) => path.startsWith(`control-plane/goals/${goalId}`)).length;

    act(() => {
      push?.("event: lagged\ndata: {\"type\":\"lagged\",\"notice\":\"cursor_expired_or_slow_consumer\"}\n\n");
    });
    await waitFor(() => expect(screen.getByTestId("sse-cursor").textContent).not.toContain("11"));
    await waitFor(() => expect(get.mock.calls.filter(([path]) => path.startsWith("control-plane/overview")).length).toBeGreaterThan(overviewCallsAfterEvent));
    await waitFor(() => expect(get.mock.calls.filter(([path]) => path.startsWith(`control-plane/goals/${goalId}`)).length).toBeGreaterThan(goalCallsAfterEvent));

    const signal = init.signal as AbortSignal;
    expect(signal.aborted).toBe(false);
    view.unmount();
    expect(signal.aborted).toBe(true);
    await waitFor(() => expect(cancelled).toBe(true));
  });

  it("parses SSE frames, ignores heartbeat comments, and reports zero approval decision buttons", async () => {
    const frames: Array<{ event: string; id: string | null; data: string }> = [];
    let heartbeats = 0;
    const parser = parseSSEStream({
      onHeartbeat: () => { heartbeats += 1; },
      onEvent: (frame) => frames.push(frame),
    });
    parser.push(": heartbeat\n\nid: 5\nevent: approval_changed\ndata: {\"type\":");
    parser.push(" \"ApprovalChanged\"}\n\n");
    parser.flush();
    expect(heartbeats).toBe(1);
    expect(frames).toEqual([{ event: "approval_changed", id: "5", data: "{\"type\": \"ApprovalChanged\"}" }]);

    const splitCrlfFrames: Array<{ event: string; id: string | null; data: string }> = [];
    const crlfParser = parseSSEStream({ onEvent: (frame) => splitCrlfFrames.push(frame) });
    crlfParser.push("id: 6\r");
    crlfParser.push("\nevent: plan_state_changed\r\ndata: {}\r\n\r");
    expect(splitCrlfFrames).toEqual([]);
    crlfParser.push("\n");
    expect(splitCrlfFrames).toEqual([{ event: "plan_state_changed", id: "6", data: "{}" }]);

    const goal = mainGoal();
    goal.pending_approval_count = 3;
    const { client } = makeClient(goal);
    const fetchImpl = validSseFetch() as unknown as typeof fetch;
    const view = render(<ControlPlaneWorkbench client={client} language="zh-CN" fetchImpl={fetchImpl} />);
    await screen.findByTestId("readonly-approval-banner");
    expect(screen.getByTestId("readonly-approval-banner").textContent).toContain("LocalOperatorSession");
    for (const button of within(view.container).getAllByRole("button")) {
      expect(button.textContent || "").not.toMatch(/approve|deny|revoke|allow|批准|拒绝|撤销/i);
      expect(button.getAttribute("aria-label") || "").not.toMatch(/approve|deny|revoke|allow|批准|拒绝|撤销/i);
    }
  });

  it.each([401, 403])("stops reconnecting immediately on HTTP %s SSE denial", async (status) => {
    const goal = mainGoal();
    const { client } = makeClient(goal);
    const onUnauthorized = vi.fn();
    const fetchImpl = vi.fn(async () => new Response(JSON.stringify({ error: "denied" }), {
      status,
      headers: { "Content-Type": "application/json" },
    }));
    render(
      <ControlPlaneWorkbench
        client={client}
        language="en"
        onUnauthorized={onUnauthorized}
        fetchImpl={fetchImpl as unknown as typeof fetch}
      />,
    );
    await screen.findByTestId("control-plane-workbench");
    await waitFor(() => expect(screen.getByTestId("sse-pulse").getAttribute("data-status")).toBe("error"));
    await waitFor(() => expect(fetchImpl).toHaveBeenCalledTimes(1));
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(onUnauthorized).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
  });

  it("renders human-readable English enum labels instead of raw snake_case values", async () => {
    const goal = mainGoal();
    const nodeA = goal.task_dag.nodes[0];
    nodeA.leases = [{ ...nodeA.leases[0], state: "verifying_quiesced" }];
    const detail = makeTaskDetail();
    detail.attempts[0] = { ...detail.attempts[0], state: "expired", lease_active: false };
    detail.verification_evidence = [
      { ...detail.verification_evidence[0], evidence_id: "wc_evidence_controlplane01", verdict: "stale", completeness: "incomplete", reviewer_verdict: "changes_requested" },
      { ...detail.verification_evidence[0], evidence_id: "wc_evidence_controlplane02", verdict: "unproven", completeness: "complete", reviewer_verdict: "blocked" },
    ];
    detail.budgets = [{ ...detail.budgets[0], scope_kind: "attempt", status: "warned" }];
    const { client } = makeClient(goal, detail);
    const fetchImpl = validSseFetch() as unknown as typeof fetch;
    const view = render(<ControlPlaneWorkbench client={client} language="en" fetchImpl={fetchImpl} />);
    fireEvent.click(await screen.findByTestId(`dag-node-${taskA}`));

    expect(await screen.findByText("Verifying (Quiesced)")).toBeTruthy();
    expect(view.container.textContent).not.toContain("verifying_quiesced");

    fireEvent.click(screen.getByRole("tab", { name: "Live Run" }));
    expect(await screen.findByText("Attempt expired")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Snapshots" }));
    expect(await screen.findByText("Evidence stale")).toBeTruthy();
    expect(screen.getByText("Snapshot incomplete")).toBeTruthy();
    expect(screen.getByText("Changes requested")).toBeTruthy();
    expect(screen.getByText("Evidence unproven")).toBeTruthy();
    expect(screen.getByText("Snapshot complete")).toBeTruthy();
    expect(screen.getByText("Review blocked")).toBeTruthy();
    expect(view.container.textContent).not.toContain("changes_requested");

    fireEvent.click(screen.getByRole("tab", { name: "Budget" }));
    expect(await screen.findByText(/Attempt scope/)).toBeTruthy();
    expect(screen.getByText("Budget warning")).toBeTruthy();
    expect(view.container.textContent).not.toContain("scope_kind");
    expect(view.container.textContent).not.toContain("warned");
  });
});
