import { useCallback, useEffect, useState } from "react";
import { useLocale, type MessageKey } from "../../i18n/locale";
import {
  decideApproval,
  listPendingApprovals,
  type ApprovalsApiOptions,
  type ApprovalOrigin,
  type ApprovalRiskClass,
  type HumanApproval,
} from "./approvals-api";

export interface ApprovalsPanelProps extends Partial<ApprovalsApiOptions> {
  pollIntervalMs?: number;
  now?: () => number;
  onPendingCount?: (count: number) => void;
}

const ORIGIN_KEYS: Record<ApprovalOrigin, MessageKey> = {
  tool_gate: "approvals.origin.tool_gate",
  plan_approval: "approvals.origin.plan_approval",
  acp_permission: "approvals.origin.acp_permission",
  budget_topup: "approvals.origin.budget_topup",
};

const RISK_KEYS: Record<ApprovalRiskClass, MessageKey> = {
  protected_path_write: "approvals.risk.protected_path_write",
  destructive_mutation: "approvals.risk.destructive_mutation",
  release_or_external_push: "approvals.risk.release_or_external_push",
  external_account_write: "approvals.risk.external_account_write",
  sensitive_data_access: "approvals.risk.sensitive_data_access",
  network_or_credential_expansion: "approvals.risk.network_or_credential_expansion",
  security_policy_mutation: "approvals.risk.security_policy_mutation",
};

export function approvalRiskLabel(risk: ApprovalRiskClass, t: (key: MessageKey) => string): string {
  const key = RISK_KEYS[risk];
  return key ? t(key) : risk;
}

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

export function approvalOriginOf(approval: HumanApproval): ApprovalOrigin {
  return approval.approval_origin && ORIGIN_KEYS[approval.approval_origin]
    ? approval.approval_origin
    : "tool_gate";
}

export function approvalBindingEntries(approval: HumanApproval): Array<[string, string]> {
  const bindings = approval.origin_binding_redacted;
  if (!bindings || typeof bindings !== "object") return [];
  return Object.entries(bindings).filter(([key, value]) => key !== "approval_origin" && value !== null && value !== undefined);
}

function remainingLabel(expiresAt: number, nowMs: number, t: (key: "approvals.expiresIn" | "approvals.expired", params?: Record<string, string | number>) => string): string {
  const remainingSeconds = Math.max(0, expiresAt - Math.floor(nowMs / 1000));
  if (remainingSeconds <= 0) return t("approvals.expired");
  const minutes = Math.floor(remainingSeconds / 60);
  const seconds = remainingSeconds % 60;
  return t("approvals.expiresIn", { time: `${minutes}:${String(seconds).padStart(2, "0")}` });
}

export function ApprovalsPanel({ baseUrl, operatorToken, fetchImpl, pollIntervalMs = 5000, now = Date.now, onPendingCount }: ApprovalsPanelProps) {
  const { t } = useLocale();
  const [approvals, setApprovals] = useState<HumanApproval[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [, setTick] = useState(0);
  const enabled = Boolean(baseUrl && operatorToken);
  const options: ApprovalsApiOptions | null = enabled
    ? { baseUrl: baseUrl as string, operatorToken: operatorToken as string, fetchImpl }
    : null;

  const refresh = useCallback(async () => {
    if (!options) {
      setLoading(false);
      setApprovals([]);
      return;
    }
    try {
      const rows = await listPendingApprovals(options);
      setApprovals(rows);
      setError(false);
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }, [options?.baseUrl, options?.operatorToken, fetchImpl, onPendingCount]);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    const load = async () => {
      try {
        const rows = await listPendingApprovals(options as ApprovalsApiOptions);
        if (!cancelled) {
          setApprovals(rows);
          setError(false);
        }
      } catch {
        if (!cancelled) setError(true);
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void load();
    const timer = pollIntervalMs > 0 ? window.setInterval(() => { void load(); }, pollIntervalMs) : undefined;
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearInterval(timer);
    };
  }, [enabled, options?.baseUrl, options?.operatorToken, fetchImpl, pollIntervalMs]);

  useEffect(() => {
    if (!enabled || loading || error) return;
    onPendingCount?.(approvals.length);
  }, [enabled, loading, error, approvals.length, onPendingCount]);

  useEffect(() => {
    if (!enabled) return;
    const countdown = window.setInterval(() => setTick((value) => value + 1), 1000);
    return () => window.clearInterval(countdown);
  }, [enabled]);

  const decide = async (approvalId: string, decision: "approve" | "deny" | "revoke") => {
    if (!options || busyId) return;
    setBusyId(approvalId);
    try {
      await decideApproval(options, approvalId, decision);
      setApprovals((rows) => rows.filter((row) => row.approval_id !== approvalId));
      setError(false);
    } catch {
      setError(true);
    } finally {
      setBusyId(null);
    }
  };

  if (!enabled) return null;
  const nowMs = now();
  return (
    <section className="approvals-panel" aria-labelledby="approvals-title">
      <header className="approvals-header">
        <h2 id="approvals-title">{t("approvals.title")}</h2>
        <span className="approvals-badge" aria-label={t("approvals.pendingCount", { count: approvals.length })}>
          {approvals.length}
        </span>
      </header>
      {error && <p role="alert">{t("approvals.error")}</p>}
      {!loading && !error && approvals.length === 0 && <p className="approvals-empty">{t("approvals.empty")}</p>}
      {approvals.length > 0 && (
        <ul className="approvals-list">
          {approvals.map((approval) => {
            const origin = approvalOriginOf(approval);
            const bindings = approvalBindingEntries(approval);
            return (
              <li key={approval.approval_id} className="approvals-row" data-approval-origin={origin}>
                <div className="approvals-summary">
                  <div className="approvals-origin-row">
                    <span className={`approvals-origin approvals-origin-${origin}`} data-origin={origin}>
                      {t(ORIGIN_KEYS[origin])}
                    </span>
                    <strong>{approval.tool_name}</strong>
                  </div>
                  <span className="approvals-risk" data-risk={approval.risk_class}>{approvalRiskLabel(approval.risk_class, t)}</span>
                  {approval.project && <span className="approvals-project">{approval.project}</span>}
                  <p>{approval.action_summary}</p>
                  {(approval.control_plan_id || approval.agent_task_id || approval.agent_task_attempt_id) && (
                    <dl className="approvals-identifiers">
                      {approval.control_plan_id && (
                        <div><dt>{t("approvals.planId")}</dt><dd><code>{approval.control_plan_id}</code></dd></div>
                      )}
                      {approval.agent_task_id && (
                        <div><dt>{t("approvals.taskId")}</dt><dd><code>{approval.agent_task_id}</code></dd></div>
                      )}
                      {approval.agent_task_attempt_id && (
                        <div><dt>{t("approvals.attemptId")}</dt><dd><code>{approval.agent_task_attempt_id}</code></dd></div>
                      )}
                    </dl>
                  )}
                  {bindings.length > 0 && (
                    <dl className="approvals-bindings" aria-label={t("approvals.bindings")}>
                      {bindings.map(([key, value]) => (
                        <div key={key}>
                          <dt>{BINDING_KEYS[key] ? t(BINDING_KEYS[key]) : key}</dt>
                          <dd><code>{value}</code></dd>
                        </div>
                      ))}
                    </dl>
                  )}
                  <time className="approvals-expiry">{remainingLabel(approval.expires_at, nowMs, t)}</time>
                </div>
                <div className="approvals-actions">
                  <button
                    type="button"
                    className="primary-button"
                    disabled={busyId === approval.approval_id}
                    onClick={() => void decide(approval.approval_id, "approve")}
                  >
                    {t("approvals.approve")}
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={busyId === approval.approval_id}
                    onClick={() => void decide(approval.approval_id, "deny")}
                  >
                    {t("approvals.deny")}
                  </button>
                  <button
                    type="button"
                    className="text-button approvals-revoke-button"
                    disabled={busyId === approval.approval_id}
                    onClick={() => void decide(approval.approval_id, "revoke")}
                  >
                    {t("approvals.revoke")}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
