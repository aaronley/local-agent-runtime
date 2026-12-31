import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { desktopApi } from "../../lib/desktop-api";
import { useConnectionsTools } from "../../i18n/connections-tools";
import type { CloudflareConnectionStatus, GeminiProviderPreference, TailscaleFunnelPreflight, TunnelConnection } from "../../models/connections-tools";
import { defaultGeminiProfile, tailscalePreflightMessageKey } from "./gemini-status";
import { CloudflareConnectionCard } from "./CloudflareConnectionCard";
import { RuntimeCredentialCopy } from "../../components/RuntimeCredentialCopy";
import type { DesktopState } from "../../models/topology";

export interface PrepareGeminiOptions {
  provider_preference?: GeminiProviderPreference;
  funnel_port?: number;
}

interface Props {
  state: DesktopState;
  profiles: TunnelConnection[];
  preparation?: ReactNode;
  busy: boolean;
  preparing: boolean;
  canStart: boolean;
  onPrepare: (profile: TunnelConnection | null, options?: PrepareGeminiOptions) => void;
  onNamed: () => void;
  onRepair: () => void;
  onRestartServer?: () => void;
  onEdit: (profile: TunnelConnection) => void;
  onDelete: (profile: TunnelConnection) => void;
}

const FUNNEL_PORTS = [443, 8443, 10000] as const;

function tailscaleOrigin(dnsName: string, port: number) {
  return port === 443 ? `https://${dnsName}` : `https://${dnsName}:${port}`;
}

export function GeminiConnections({ state, profiles, preparation, busy, preparing, canStart, onPrepare, onNamed, onRepair, onRestartServer, onEdit, onDelete }: Props) {
  const c = useConnectionsTools();
  const [selection, setSelection] = useState<{ id: string } | { kind: "tailscale_funnel" | "cloudflare_named" | "cloudflare_quick" } | null>(null);
  const [activeProfileId, setActiveProfileId] = useState<string | null>(null);
  const activeProbeSequence = useRef(0);
  const profileProbeKey = profiles.map(profile => `${profile.id}:${profile.revision}`).join("|");
  const providerLabel = (profile: TunnelConnection) => {
    switch (profile.provider?.kind) {
      case "tailscale_funnel": return c("tailscaleFunnel");
      case "cloudflare_named": return c("cloudflareNamed");
      case "cloudflare_quick": return c("cloudflareQuick");
      default: return null;
    }
  };
  const preferredId = selection && !("id" in selection) && selection.kind === "tailscale_funnel" ? "gemini-tailscale"
    : selection && !("id" in selection) && selection.kind === "cloudflare_quick" ? "gemini-quick"
    : null;
  const selected = profiles.find(profile => selection && ("id" in selection ? profile.id === selection.id : profile.provider?.kind === selection.kind
      && (!preferredId || profile.id === preferredId)))
    ?? profiles.find(profile => selection && !("id" in selection) && profile.provider?.kind === selection.kind)
    ?? defaultGeminiProfile(profiles, activeProfileId);
  const named = selected?.provider?.kind === "cloudflare_named";
  const ingressPort = state.topology?.server.kind === "local" ? state.connections?.cloudflare_ingress_port : undefined;
  const [preflight, setPreflight] = useState<TailscaleFunnelPreflight | null>(null);
  const [preflightState, setPreflightState] = useState<"loading" | "ready" | "failed">("loading");
  const mounted = useRef(true);
  const preflightSequence = useRef(0);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; ++preflightSequence.current; ++activeProbeSequence.current; };
  }, []);
  useEffect(() => {
    const attempt = ++activeProbeSequence.current;
    if (!canStart || profiles.length <= 1) {
      setActiveProfileId(null);
      return;
    }
    void Promise.allSettled(profiles.map(profile => desktopApi.cloudflareConnection({ action: "status", profile_id: profile.id })))
      .then(results => {
        if (!mounted.current || attempt !== activeProbeSequence.current) return;
        const activeIndex = results.findIndex((result, index) => {
          if (result.status !== "fulfilled" || !result.value || typeof result.value !== "object") return false;
          const status = result.value as CloudflareConnectionStatus;
          const profile = profiles[index];
          return Boolean(profile)
            && status.profile_id === profile.id
            && (!profile.configuration_id || status.configuration_id === profile.configuration_id)
            && (status.lifecycle === "running" || status.lifecycle === "starting" || status.lifecycle === "disconnected");
        });
        setActiveProfileId(activeIndex >= 0 ? profiles[activeIndex].id : null);
      })
      .catch(() => {
        if (mounted.current && attempt === activeProbeSequence.current) setActiveProfileId(null);
      });
  }, [canStart, profileProbeKey]);
  const checkPreflight = useCallback(async () => {
    const attempt = ++preflightSequence.current;
    setPreflightState("loading");
    setPreflight(null);
    try {
      const next = await desktopApi.tailscaleFunnelPreflight(ingressPort ? `http://127.0.0.1:${ingressPort}` : null);
      if (!mounted.current || attempt !== preflightSequence.current) return;
      setPreflight(next);
      setPreflightState("ready");
    } catch {
      if (!mounted.current || attempt !== preflightSequence.current) return;
      setPreflightState("failed");
    }
  }, [ingressPort]);
  useEffect(() => { void checkPreflight(); }, [checkPreflight]);

  const connectTailscale = (requestedPort?: number) => {
    if (!preflight) return;
    const port = requestedPort
      ?? preflight.recommended_port
      ?? preflight.available_ports.find(candidate => FUNNEL_PORTS.includes(candidate as typeof FUNNEL_PORTS[number]));
    if (!port) return;
    setSelection({ kind: "tailscale_funnel" });
    onPrepare(null, { provider_preference: "tailscale_funnel", funnel_port: port });
  };
  const chooseAlternative = () => {
    const alternative = profiles.find(profile => profile.provider?.kind === (named ? "cloudflare_quick" : "cloudflare_named"));
    if (alternative) setSelection({ id: alternative.id });
    else {
      setSelection({ kind: named ? "cloudflare_quick" : "cloudflare_named" });
      if (named) onPrepare(null, { provider_preference: "cloudflare_quick" });
      else onNamed();
    }
  };
  const chooseNamed = () => {
    const existingNamed = profiles.find(profile => profile.provider?.kind === "cloudflare_named");
    if (existingNamed) setSelection({ id: existingNamed.id });
    else {
      setSelection({ kind: "cloudflare_named" });
      onNamed();
    }
  };
  const availableAlternatives = preflight?.available_ports.filter(port => port !== 443 && FUNNEL_PORTS.includes(port as typeof FUNNEL_PORTS[number])) ?? [];
  const portConflict = Boolean(preflight?.occupied_ports.includes(443) && availableAlternatives.length > 0);
  const dnsName = preflight?.dns_name ?? null;
  const recommendedOrigin = preflight?.recommended_origin ?? (dnsName && preflight?.recommended_port ? tailscaleOrigin(dnsName, preflight.recommended_port) : null);
  const preflightBusy = busy || preparing;
  const tailscalePanel = <section className="gemini-connection-profile gemini-tailscale-panel" aria-label={c("tailscaleFunnel")}>
    <header className="workspace-section-heading">
      <div>
        <h3>{c("tailscaleFunnel")}</h3>
        <p className="field-help">{c("tailscaleRecommended")}</p>
      </div>
      {preflight?.ready && <span role="status" className="connection-state">{c("tailscaleReady")}</span>}
    </header>
    {preflightState === "loading" && <p role="status">{c("tailscaleChecking")}</p>}
    {preflightState === "failed" && <div className="gemini-endpoint-pending" role="status">
      <p>{c("tailscaleCheckFailed")}</p>
      <button type="button" className="secondary-button" disabled={preflightBusy} onClick={() => void checkPreflight()}>{c("tailscaleRecheck")}</button>
    </div>}
    {preflightState === "ready" && preflight && <>
      {preflight.ready ? <>
        {(preflight.recommended_origin ?? recommendedOrigin ?? dnsName) && <p>
          <span className="gemini-tailscale-origin">{c("tailscaleOrigin")}</span>
          <code>{preflight.recommended_origin ?? recommendedOrigin ?? dnsName}</code>
        </p>}
        <div className="connection-actions">
          <button type="button" className="primary-button" disabled={preflightBusy || !preflight.recommended_port && !preflight.available_ports.length} onClick={() => connectTailscale()}>{c("tailscaleConnect")}</button>
          <button type="button" className="secondary-button" disabled={preflightBusy} onClick={() => void checkPreflight()}>{c("tailscaleRecheck")}</button>
        </div>
      </> : <div className="gemini-endpoint-pending" role="status">
        <p>{c(tailscalePreflightMessageKey(preflight.reason_code))}</p>
        <button type="button" className="secondary-button" disabled={preflightBusy} onClick={() => void checkPreflight()}>{c("tailscaleRecheck")}</button>
      </div>}
      {portConflict && <div className="gemini-tailscale-conflict" role="status">
        <strong>{c("tailscalePort")} 443</strong>
        <p>{c("tailscalePortConflict")}</p>
        <div className="connection-actions">
          {availableAlternatives.map(port => <button key={port} type="button" className="secondary-button" disabled={preflightBusy}
            onClick={() => connectTailscale(port)}>{`${c("tailscaleUsePort")} ${port}`}</button>)}
        </div>
      </div>}
    </>}
  </section>;
  return <section className="gemini-connection" aria-labelledby="gemini-heading">
    <header className="workspace-section-heading">
      <h2 id="gemini-heading" tabIndex={-1}>{c("connectGemini")}</h2>
    </header>
    {preparation ?? <>
      {preparing && <p role="status">{c("preparingConnection")}</p>}
      {!selected && <>
        {tailscalePanel}
        <details className="connection-details"><summary>{c("otherConnectionMethods")}</summary>
          <p>{c("geminiSetupHelp")}</p>
          <p className="field-help">{c("quickReauthorize")}</p>
          <div className="connection-actions">
            <button type="button" className="secondary-button" disabled={busy} onClick={() => onPrepare(null, { provider_preference: "cloudflare_quick" })}>{c("quickTrial")}</button>
            <button type="button" className="secondary-button" disabled={busy} onClick={onNamed}>{c("fixedAddress")}</button>
          </div>
        </details>
      </>}
      {selected && <CloudflareConnectionCard
        ingressPort={ingressPort}
        profile={selected} canStart={canStart} busy={busy} onEdit={() => onEdit(selected)} onDelete={() => onDelete(selected)}
        onRepair={onRepair} onRestartServer={onRestartServer} onEnableRegistration={() => onPrepare(selected)} />}
      {selected && <details className="connection-details"><summary>{c("otherConnectionMethods")}</summary>
        {profiles.length > 1 && <label>{c("chooseProfile")} <select disabled={busy} value={selected?.id} onChange={event => setSelection({ id: event.currentTarget.value })}>
          {profiles.map(profile => {
            const label = providerLabel(profile);
            return <option key={profile.id} value={profile.id}>{label ? `${profile.name} · ${label}` : profile.name}</option>;
          })}
        </select></label>}
        {selected.provider?.kind === "tailscale_funnel" ? <div className="connection-actions">
          <button type="button" className="secondary-button" disabled={busy} onClick={() => { setSelection({ kind: "cloudflare_quick" }); onPrepare(null, { provider_preference: "cloudflare_quick" }); }}>{c("quickTrial")}</button>
          <button type="button" className="secondary-button" disabled={busy} onClick={chooseNamed}>{c("fixedAddress")}</button>
        </div> : <>
          {tailscalePanel}
          <div className="connection-actions">
            <button type="button" className="secondary-button" disabled={busy} onClick={chooseAlternative}>{c(named ? "quickTrial" : "fixedAddress")}</button>
          </div>
        </>}
      </details>}
    </>}
    <details className="connection-guide connection-details">
      <summary>{c("geminiSteps")}</summary>
      <p>{c("geminiInstructions")}</p>
      {canStart && selected && state.topology?.server.kind === "local" && <div className="gemini-sign-in">
        <p className="field-help">{c("geminiCredentialHelp")}</p>
        <RuntimeCredentialCopy state={state} disabled={busy} label={c("copyWebcodexCredential")} copiedLabel={c("geminiCredentialCopied")} />
      </div>}
      <details className="connection-details"><summary>{c("geminiRequirements")}</summary><p>{c("geminiEligibility")}</p></details>
    </details>
  </section>;
}
