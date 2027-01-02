import { isTauri } from "@tauri-apps/api/core";
import { desktopApi } from "../../lib/desktop-api";
import type { ApprovalDecision, HumanApproval } from "../../models/approvals";

export type { ApprovalDecision, ApprovalOrigin, ApprovalRiskClass, HumanApproval } from "../../models/approvals";

export interface ApprovalsApiOptions {
  baseUrl: string;
  operatorToken: string;
  fetchImpl?: typeof fetch;
}

const OPERATOR_CONFIRM_HEADERS = {
  "X-WebCodex-Operator-Confirm": "1",
} as const;

function base(baseUrl: string): string {
  return baseUrl.replace(/\/+$/, "");
}

function checkedDecision(decision: ApprovalDecision): ApprovalDecision {
  if (decision !== "approve" && decision !== "deny" && decision !== "revoke") {
    throw new Error(`approvals_invalid_decision:${String(decision)}`);
  }
  return decision;
}

async function parseResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    throw new Error(`approvals_request_failed:${response.status}`);
  }
  return (await response.json()) as T;
}

async function listPendingApprovalsViaFetch(options: ApprovalsApiOptions): Promise<HumanApproval[]> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const response = await fetchImpl(`${base(options.baseUrl)}/api/admin/approvals?status=pending`, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${options.operatorToken}`,
      ...OPERATOR_CONFIRM_HEADERS,
    },
  });
  const rows = await parseResponse<HumanApproval[]>(response);
  return Array.isArray(rows) ? rows.filter((row) => row.status === "pending") : [];
}

async function decideApprovalViaFetch(
  options: ApprovalsApiOptions,
  approvalId: string,
  decision: ApprovalDecision,
  reason: string | null,
): Promise<HumanApproval> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const response = await fetchImpl(
    `${base(options.baseUrl)}/api/admin/approvals/${encodeURIComponent(approvalId)}/${decision}`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${options.operatorToken}`,
        "Content-Type": "application/json",
        ...OPERATOR_CONFIRM_HEADERS,
      },
      body: JSON.stringify({ reason }),
    },
  );
  return parseResponse<HumanApproval>(response);
}

export async function listPendingApprovals(options: ApprovalsApiOptions): Promise<HumanApproval[]> {
  const rows = isTauri()
    ? await desktopApi.listHumanApprovals("pending")
    : await listPendingApprovalsViaFetch(options);
  return Array.isArray(rows) ? rows.filter((row) => row.status === "pending") : [];
}

export async function decideApproval(
  options: ApprovalsApiOptions,
  approvalId: string,
  decision: ApprovalDecision,
  reason?: string | null,
): Promise<HumanApproval> {
  const checked = checkedDecision(decision);
  const normalizedReason = reason ?? null;
  if (isTauri()) {
    return desktopApi.decideHumanApproval(approvalId, checked, normalizedReason);
  }
  return decideApprovalViaFetch(options, approvalId, checked, normalizedReason);
}
