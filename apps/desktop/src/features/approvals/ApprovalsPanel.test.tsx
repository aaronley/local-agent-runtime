import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { LocaleProvider } from "../../i18n/locale";
import { ApprovalsPanel } from "./ApprovalsPanel";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const approval = {
  approval_id: "wc_appr_abcdefgh",
  status: "pending" as const,
  requester_principal: "agent_token:worker",
  project: "demo",
  tool_name: "run_shell",
  risk_class: "destructive_mutation" as const,
  action_summary: "run_shell demo",
  created_at: 100,
  expires_at: 400,
};

function wrap(ui: React.ReactNode) {
  return render(<LocaleProvider>{ui}</LocaleProvider>);
}

describe("ApprovalsPanel", () => {
  it("renders pending approvals with redacted summary, risk, project and countdown", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse([approval]));
    wrap(<ApprovalsPanel baseUrl="http://127.0.0.1:8080" operatorToken="wc_op_test" fetchImpl={fetchImpl} now={() => 100_000} pollIntervalMs={0} />);
    await screen.findByText("run_shell");
    expect(screen.getByText("Destructive mutation")).toBeVisible();
    expect(screen.getByText("demo")).toBeVisible();
    expect(screen.getByText("run_shell demo")).toBeVisible();
    expect(document.querySelector(".approvals-badge")).toBeTruthy();
    expect(fetchImpl).toHaveBeenCalledWith(
      "http://127.0.0.1:8080/api/admin/approvals?status=pending",
      expect.objectContaining({
        method: "GET",
        headers: expect.objectContaining({
          Authorization: "Bearer wc_op_test",
          "X-WebCodex-Operator-Confirm": "1",
        }),
      }),
    );
  });

  it("sends approve and deny requests with operator confirmation and removes the row", async () => {
    const second = { ...approval, approval_id: "wc_appr_ijklmnop" };
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse([approval, second]))
      .mockResolvedValueOnce(jsonResponse({ ...approval, status: "approved" }))
      .mockResolvedValueOnce(jsonResponse({ ...second, status: "denied" }));
    wrap(<ApprovalsPanel baseUrl="http://127.0.0.1:8080" operatorToken="wc_op_test" fetchImpl={fetchImpl} now={() => 100_000} pollIntervalMs={0} />);
    await screen.findAllByText("run_shell");
    const approveButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".approvals-actions .primary-button"));
    fireEvent.click(approveButtons[0]);
    await waitFor(() => expect(fetchImpl).toHaveBeenCalledTimes(2));
    expect(fetchImpl.mock.calls[1][0]).toBe("http://127.0.0.1:8080/api/admin/approvals/wc_appr_abcdefgh/approve");
    expect(fetchImpl.mock.calls[1][1]).toEqual(expect.objectContaining({
      method: "POST",
      headers: expect.objectContaining({ "X-WebCodex-Operator-Confirm": "1" }),
    }));
    await waitFor(() => expect(screen.getAllByText("run_shell").length).toBe(1));
    const denyButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".approvals-actions .secondary-button"));
    fireEvent.click(denyButtons[0]);
    await waitFor(() => expect(fetchImpl).toHaveBeenCalledTimes(3));
    expect(fetchImpl.mock.calls[2][0]).toBe("http://127.0.0.1:8080/api/admin/approvals/wc_appr_ijklmnop/deny");
  });

  it("renders empty and error states", async () => {
    const emptyFetch = vi.fn().mockResolvedValue(jsonResponse([]));
    const { unmount } = wrap(<ApprovalsPanel baseUrl="http://127.0.0.1:8080" operatorToken="wc_op_test" fetchImpl={emptyFetch} pollIntervalMs={0} />);
    await waitFor(() => expect(document.querySelector(".approvals-empty")).toBeTruthy());
    unmount();

    const errorFetch = vi.fn().mockResolvedValue(jsonResponse({ error: "denied" }, 403));
    wrap(<ApprovalsPanel baseUrl="http://127.0.0.1:8080" operatorToken="wc_op_test" fetchImpl={errorFetch} pollIntervalMs={0} />);
    await screen.findByRole("alert");
  });

  const originApprovals = [
    { ...approval, approval_id: "wc_appr_toolgate", tool_name: "run_shell", approval_origin: "tool_gate" as const },
    {
      ...approval,
      approval_id: "wc_appr_plan",
      tool_name: "submit_control_plan",
      approval_origin: "plan_approval" as const,
      control_plan_id: "wc_plan_12345678",
      origin_binding_redacted: {
        approval_origin: "plan_approval",
        plan_id: "wc_plan_12345678",
        goal_id: "wc_goal_1234567890",
        goal_revision: "2",
        plan_spec_sha256: "deadbeef",
      },
    },
    {
      ...approval,
      approval_id: "wc_appr_acp",
      tool_name: "acp_permission",
      approval_origin: "acp_permission" as const,
      agent_task_id: "wc_task_12345678",
      agent_task_attempt_id: "wc_attempt_12345678",
      origin_binding_redacted: {
        approval_origin: "acp_permission",
        run_id: "wc_run_12345678",
        option_id: "allow_once",
        session_id: "sess-1",
      },
    },
    {
      ...approval,
      approval_id: "wc_appr_budget",
      tool_name: "request_budget_topup",
      approval_origin: "budget_topup" as const,
      origin_binding_redacted: {
        approval_origin: "budget_topup",
        budget_id: "wc_budget_12345678",
        cap_delta: "5000000",
        expected_status: "exhausted",
        scope_kind: "task",
      },
    },
  ];

  function originFetch() {
    return vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/admin/approvals?status=pending")) return jsonResponse(originApprovals);
      if (url.includes("/approve") || url.includes("/deny") || url.includes("/revoke")) {
        return jsonResponse({ ...approval, status: "approved" });
      }
      return jsonResponse({ error: "unexpected" }, 404);
    });
  }

  it("renders all four approval origins with redacted bindings in English and sends approve, deny, and revoke decisions", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "en-US");
    const fetchImpl = originFetch();
    wrap(<ApprovalsPanel baseUrl="http://127.0.0.1:8080" operatorToken="wc_op_test" fetchImpl={fetchImpl} now={() => 100_000} pollIntervalMs={0} />);
    await screen.findAllByText("submit_control_plan");

    for (const badge of ["Tool Gate", "Plan Approval", "ACP Permission", "Budget Top-up"]) {
      expect(screen.getByText(badge)).toBeVisible();
    }
    const planRow = document.querySelector<HTMLElement>('li[data-approval-origin="plan_approval"]')!;
    expect(within(planRow).getAllByText("wc_plan_12345678").length).toBeGreaterThan(0);
    expect(within(planRow).getByText("Plan ID")).toBeVisible();
    expect(within(planRow).getByText("Goal revision")).toBeVisible();
    const acpRow = document.querySelector<HTMLElement>('li[data-approval-origin="acp_permission"]')!;
    expect(within(acpRow).getByText("wc_run_12345678")).toBeVisible();
    expect(within(acpRow).getByText("wc_attempt_12345678")).toBeVisible();
    const budgetRow = document.querySelector<HTMLElement>('li[data-approval-origin="budget_topup"]')!;
    expect(within(budgetRow).getByText("Cap increase")).toBeVisible();
    expect(within(budgetRow).getByText("5000000")).toBeVisible();
    for (const button of screen.getAllByRole("button")) {
      expect(button.textContent).not.toMatch(/allow.?always/i);
    }

    fireEvent.click(within(planRow).getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(fetchImpl).toHaveBeenCalledWith(
      "http://127.0.0.1:8080/api/admin/approvals/wc_appr_plan/approve",
      expect.objectContaining({ method: "POST", headers: expect.objectContaining({ "X-WebCodex-Operator-Confirm": "1" }) }),
    ));
    await waitFor(() => expect(document.querySelector('li[data-approval-origin="plan_approval"]')).toBeNull());

    const acpAfter = document.querySelector<HTMLElement>('li[data-approval-origin="acp_permission"]')!;
    fireEvent.click(within(acpAfter).getByRole("button", { name: "Deny" }));
    await waitFor(() => expect(fetchImpl).toHaveBeenCalledWith(
      "http://127.0.0.1:8080/api/admin/approvals/wc_appr_acp/deny",
      expect.objectContaining({ method: "POST" }),
    ));

    const budgetAfter = document.querySelector<HTMLElement>('li[data-approval-origin="budget_topup"]')!;
    fireEvent.click(within(budgetAfter).getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(fetchImpl).toHaveBeenCalledWith(
      "http://127.0.0.1:8080/api/admin/approvals/wc_appr_budget/revoke",
      expect.objectContaining({ method: "POST" }),
    ));
  });

  it("renders localized origin badges, bindings, and decisions in zh-CN", async () => {
    window.localStorage.setItem("webcodex.desktop.locale", "zh-CN");
    const fetchImpl = originFetch();
    wrap(<ApprovalsPanel baseUrl="http://127.0.0.1:8080" operatorToken="wc_op_test" fetchImpl={fetchImpl} now={() => 100_000} pollIntervalMs={0} />);
    await screen.findAllByText("submit_control_plan");
    for (const badge of ["工具门禁", "计划审批", "ACP 权限请求", "预算追加"]) {
      expect(screen.getByText(badge)).toBeVisible();
    }
    const planRow = document.querySelector<HTMLElement>('li[data-approval-origin="plan_approval"]')!;
    expect(within(planRow).getByText("计划 ID")).toBeVisible();
    expect(within(planRow).getByText("Goal 修订")).toBeVisible();
    const budgetRow = document.querySelector<HTMLElement>('li[data-approval-origin="budget_topup"]')!;
    expect(within(budgetRow).getByText("上限增量")).toBeVisible();
    expect(within(budgetRow).getByText("预期状态")).toBeVisible();
    expect(screen.getAllByRole("button", { name: "批准" }).length).toBe(4);
    expect(screen.getAllByRole("button", { name: "拒绝" }).length).toBe(4);
    expect(screen.getAllByRole("button", { name: "撤销" }).length).toBe(4);
  });
});
