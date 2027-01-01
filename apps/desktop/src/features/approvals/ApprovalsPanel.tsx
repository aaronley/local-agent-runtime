import { useCallback, useEffect, useState } from "react";
import { useLocale } from "../../i18n/locale";
import {
  decideApproval,
  listPendingApprovals,
  type ApprovalsApiOptions,
  type HumanApproval,
} from "./approvals-api";

export interface ApprovalsPanelProps extends Partial<ApprovalsApiOptions> {
  pollIntervalMs?: number;
  now?: () => number;
  onPendingCount?: (count: number) => void;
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

  const decide = async (approvalId: string, decision: "approve" | "deny") => {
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
          {approvals.map((approval) => (
            <li key={approval.approval_id} className="approvals-row">
              <div className="approvals-summary">
                <strong>{approval.tool_name}</strong>
                <span className="approvals-risk">{approval.risk_class}</span>
                {approval.project && <span className="approvals-project">{approval.project}</span>}
                <p>{approval.action_summary}</p>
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
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
