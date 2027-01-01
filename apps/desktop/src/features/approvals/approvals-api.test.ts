import { beforeEach, describe, expect, it, vi } from "vitest";
import type { HumanApproval } from "../../models/approvals";

const core = vi.hoisted(() => ({
  invoke: vi.fn(),
  isTauri: vi.fn(() => true),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: core.invoke,
  isTauri: core.isTauri,
}));

import { decideApproval, listPendingApprovals } from "./approvals-api";

const pendingApproval: HumanApproval = {
  approval_id: "wc_appr_abcdefgh",
  status: "pending",
  requester_principal: "agent_token:worker",
  project: "demo",
  tool_name: "run_shell",
  risk_class: "destructive_mutation",
  action_summary: "run_shell demo",
  created_at: 100,
  expires_at: 400,
};

const options = {
  baseUrl: "http://127.0.0.1:8080/",
  operatorToken: "wc_op_test",
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("approvals-api Tauri IPC path", () => {
  beforeEach(() => {
    core.invoke.mockReset();
    core.isTauri.mockReset();
  });

  it("lists pending approvals through Tauri IPC without using WebView fetch", async () => {
    core.isTauri.mockReturnValue(true);
    const approved = { ...pendingApproval, approval_id: "wc_appr_ijklmnop", status: "approved" as const };
    core.invoke.mockResolvedValue([pendingApproval, approved]);
    const fetchImpl = vi.fn();

    const rows = await listPendingApprovals({ ...options, fetchImpl });

    expect(core.invoke).toHaveBeenCalledWith("list_human_approvals", { status: "pending" });
    expect(rows).toEqual([pendingApproval]);
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("decides approvals through Tauri IPC with validated decisions and optional reason", async () => {
    core.isTauri.mockReturnValue(true);
    core.invoke.mockImplementation(async (_command: string, args: { decision: string }) => ({
      ...pendingApproval,
      status: args.decision === "deny" ? "denied" : args.decision === "revoke" ? "revoked" : "approved",
    }));

    await decideApproval(options, "wc_appr_abcdefgh", "approve", "reviewed");
    expect(core.invoke).toHaveBeenLastCalledWith("decide_human_approval", {
      approvalId: "wc_appr_abcdefgh",
      decision: "approve",
      reason: "reviewed",
    });

    await decideApproval(options, "wc_appr_ijklmnop", "deny");
    expect(core.invoke).toHaveBeenLastCalledWith("decide_human_approval", {
      approvalId: "wc_appr_ijklmnop",
      decision: "deny",
      reason: null,
    });

    await decideApproval(options, "wc_appr_ijklmnop", "revoke", "cleanup");
    expect(core.invoke).toHaveBeenLastCalledWith("decide_human_approval", {
      approvalId: "wc_appr_ijklmnop",
      decision: "revoke",
      reason: "cleanup",
    });
  });

  it("rejects unknown decisions before invoking IPC", async () => {
    core.isTauri.mockReturnValue(true);
    await expect(
      decideApproval(options, "wc_appr_abcdefgh", "delete" as unknown as "deny"),
    ).rejects.toThrow("approvals_invalid_decision:delete");
    expect(core.invoke).not.toHaveBeenCalled();
  });

  it("falls back to mockable fetch outside the Tauri WebView", async () => {
    core.isTauri.mockReturnValue(false);
    const fetchImpl = vi
      .fn()
      .mockResolvedValueOnce(
        jsonResponse([pendingApproval, { ...pendingApproval, status: "approved" }]),
      )
      .mockResolvedValueOnce(jsonResponse({ ...pendingApproval, status: "denied" }));

    const rows = await listPendingApprovals({ ...options, fetchImpl });
    expect(rows).toEqual([pendingApproval]);
    expect(core.invoke).not.toHaveBeenCalled();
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

    await decideApproval({ ...options, fetchImpl }, "wc_appr_abcdefgh", "deny", "no");
    expect(fetchImpl.mock.calls[1][0]).toBe(
      "http://127.0.0.1:8080/api/admin/approvals/wc_appr_abcdefgh/deny",
    );
    expect(fetchImpl.mock.calls[1][1]).toEqual(
      expect.objectContaining({
        method: "POST",
        headers: expect.objectContaining({
          Authorization: "Bearer wc_op_test",
          "Content-Type": "application/json",
          "X-WebCodex-Operator-Confirm": "1",
        }),
        body: JSON.stringify({ reason: "no" }),
      }),
    );
  });
});
