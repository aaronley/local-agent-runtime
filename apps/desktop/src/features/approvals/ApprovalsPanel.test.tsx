import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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
    const fetchImpl = vi.fn().mockResolvedValue(jsonResponse([approval]));
    wrap(<ApprovalsPanel baseUrl="http://127.0.0.1:8080" operatorToken="wc_op_test" fetchImpl={fetchImpl} now={() => 100_000} pollIntervalMs={0} />);
    await screen.findByText("run_shell");
    expect(screen.getByText("destructive_mutation")).toBeVisible();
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
});
