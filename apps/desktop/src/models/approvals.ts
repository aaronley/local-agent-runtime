export type ApprovalRiskClass =
  | "protected_path_write"
  | "destructive_mutation"
  | "release_or_external_push"
  | "external_account_write"
  | "sensitive_data_access"
  | "network_or_credential_expansion"
  | "security_policy_mutation";

export type ApprovalDecision = "approve" | "deny" | "revoke";

export type ApprovalOrigin = "tool_gate" | "plan_approval" | "acp_permission" | "budget_topup";

export interface HumanApproval {
  approval_id: string;
  status: "pending" | "approved" | "denied" | "expired" | "consumed" | "revoked";
  requester_principal: string;
  project?: string | null;
  tool_name: string;
  risk_class: ApprovalRiskClass;
  action_summary: string;
  created_at: number;
  expires_at: number;
  approval_origin?: ApprovalOrigin | null;
  agent_task_id?: string | null;
  agent_task_attempt_id?: string | null;
  control_plan_id?: string | null;
  origin_binding_redacted?: Record<string, string> | null;
}
