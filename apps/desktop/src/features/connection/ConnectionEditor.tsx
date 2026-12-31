import { useEffect, useRef, useState, type FormEvent } from "react";
import { Alert, Button, Checkbox, Select, PasswordInput, TextInput } from "@mantine/core";
import { desktopApi } from "../../lib/desktop-api";
import type { DesktopError, DesktopState } from "../../models/topology";
import { DesktopErrorAlert } from "../../components/DesktopErrorAlert";
import type { CloudflareProtocol, RefreshTokenPolicy, TunnelConnection, TunnelHostMode, TunnelProfileRequest, TunnelProvider } from "../../models/connections-tools";
import { normalizeDesktopError } from "../../i18n/presentation";
import { useProduct } from "../../i18n/product";
import { useLocale } from "../../i18n/locale";
import { useConnectionsTools } from "../../i18n/connections-tools";
import { NamedRoute } from "./NamedRoute";
import { WorkspaceDialog } from "../workspace/WorkspaceDialog";

const FUNNEL_PORTS = [443, 8443, 10000] as const;

function canonicalTailscaleOrigin(value: string, port: number): string | null {
  try {
    const url = new URL(value.trim());
    const host = url.hostname;
    const labels = host.split(".");
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash ||
        (url.pathname !== "/" && url.pathname !== "") || !host.endsWith(".ts.net") ||
        labels.length < 4 || labels.some(label => !label)) return null;
    if (url.port && Number(url.port) !== port) return null;
    return `https://${host}${port === 443 ? "" : `:${port}`}`;
  } catch {
    return null;
  }
}

export function ConnectionEditor({ ingressPort, profile, geminiNamed = false, chatgptPreset = false, initialAutostart = true, environmentId, persistentLocal, onState, onClose, onSetup }: {
  profile: TunnelConnection | null;
  persistentLocal: boolean;
  ingressPort?: number;
  environmentId?: string | null;
  geminiNamed?: boolean;
  chatgptPreset?: boolean;
  initialAutostart?: boolean;
  onState: (state: DesktopState) => void;
  onClose: () => void;
  onSetup?: () => void;
}) {
  const p = useProduct();
  const { t } = useLocale();
  const c = useConnectionsTools();
  const [name, setName] = useState(profile?.name ?? (geminiNamed ? "Gemini" : chatgptPreset ? "ChatGPT" : ""));
  const [tunnelId, setTunnelId] = useState(profile?.tunnel_id || "");
  const [apiKey, setApiKey] = useState("");
  const [providerKind, setProviderKind] = useState<TunnelProvider["kind"]>(profile?.provider?.kind ?? (geminiNamed ? "cloudflare_named" : "openai"));
  const [publicOrigin, setPublicOrigin] = useState(profile?.provider?.kind === "cloudflare_named" ? profile.provider.public_origin : "");
  const [tailscaleOrigin, setTailscaleOrigin] = useState(profile?.provider?.kind === "tailscale_funnel" ? profile.provider.public_origin : "");
  const [tailscalePort, setTailscalePort] = useState<number>(profile?.provider?.kind === "tailscale_funnel" ? profile.provider.funnel_port : 443);
  const [protocol, setProtocol] = useState<CloudflareProtocol>(
    profile?.provider?.kind === "cloudflare_named" ? profile.provider.protocol ?? "auto" : "auto",
  );
  const [cloudflareToken, setCloudflareToken] = useState("");
  const cloudflare = providerKind !== "openai";
  const cloudflareTunnel = providerKind === "cloudflare_named" || providerKind === "cloudflare_quick";
  const named = providerKind === "cloudflare_named";
  const tailscale = providerKind === "tailscale_funnel";
  const [autostart, setAutostart] = useState(profile?.autostart ?? initialAutostart);
  const [hostMode, setHostMode] = useState<TunnelHostMode>(profile?.host_mode ?? (persistentLocal ? "embedded" : "standalone"));
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<DesktopError | null>(null);
  const simpleChatgpt = chatgptPreset && profile === null;
  const submitted = useRef(false);
  const mounted = useRef(false);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  const savedDcr = profile?.oauth_dynamic_registration_enabled ?? false;
  const savedPolicy: RefreshTokenPolicy = profile?.dcr_refresh_token_policy ?? "rotating";
  const [dcr, setDcr] = useState(geminiNamed || savedDcr);
  const [keepSignedIn, setKeepSignedIn] = useState((!profile && geminiNamed) || savedPolicy === "reusable");
  const canChooseHost = persistentLocal && profile === null;
  const identityLocked = persistentLocal && profile !== null;
  const canonicalTailscale = tailscale ? canonicalTailscaleOrigin(tailscaleOrigin, tailscalePort) : null;
  const providerOptions = [
    ...(persistentLocal ? [{ value: "tailscale_funnel", label: c("tailscaleFunnel") }] : []),
    { value: "openai", label: "OpenAI Tunnel" },
    { value: "cloudflare_named", label: c("cloudflareNamed") },
    { value: "cloudflare_quick", label: c("cloudflareQuick") },
  ];
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (submitted.current || (cloudflare && !persistentLocal) || (tailscale && !canonicalTailscale)) return;
    submitted.current = true;
    setBusy(true);
    setFailure(null);
    const request: TunnelProfileRequest = {
      id: profile?.id ?? null,
      name: name.trim(),
      tunnel_id: tunnelId.trim(),
      api_key: apiKey || null,
      autostart: !cloudflare && persistentLocal && hostMode === "standalone" ? true : autostart,
      host_mode: persistentLocal ? hostMode : "standalone",
      expected_revision: profile?.revision ?? null,
    };
    if (cloudflare) {
      if (environmentId) request.expected_target = { environment_id: environmentId, configuration_id: profile?.configuration_id ?? null };
      if (!profile || dcr !== savedDcr) request.oauth_dynamic_registration_enabled = dcr;
      request.provider = named
        ? { kind: "cloudflare_named", public_origin: publicOrigin.trim().replace(/\/$/, ""), tunnel_id: tunnelId.trim(), protocol }
        : tailscale && canonicalTailscale
          ? { kind: "tailscale_funnel", public_origin: canonicalTailscale, funnel_port: tailscalePort }
          : { kind: "cloudflare_quick" };
      request.cloudflare_token = named ? cloudflareToken || null : null;
      request.api_key = null;
      if (tailscale) request.tunnel_id = "";
      if (dcr && (!profile || keepSignedIn !== (savedPolicy === "reusable"))) {
        request.dcr_refresh_token_policy = keepSignedIn ? "reusable" : "rotating";
      }
    }
    setApiKey("");
    setCloudflareToken("");
    try {
      const next = await desktopApi.saveTunnelProfile(request);
      if (!mounted.current) return;
      onState(next);
      onClose();
    } catch (error) {
      if (mounted.current) setFailure(normalizeDesktopError(error));
    } finally {
      request.api_key = null;
      if (cloudflare) request.cloudflare_token = null;
      submitted.current = false;
      if (mounted.current) setBusy(false);
    }
  };
  const selectedOwner = hostMode === "embedded" ? c("runWithServer") : c("separateTunnelService");
  return <WorkspaceDialog title={profile ? `${p("edit")} ${profile.name}` : c(simpleChatgpt ? "connectChatgpt" : geminiNamed ? "connectGemini" : "addConnection")} onClose={onClose} busy={busy}>
    <form className="profile-editor connection-profile-editor" onSubmit={event => void submit(event)} aria-busy={busy}>
      {!simpleChatgpt && <Select label={c("provider")} aria-label={c("provider")} value={providerKind} allowDeselect={false} onChange={value => { if (!value) return; setProviderKind(value as TunnelProvider["kind"]); setApiKey(""); setCloudflareToken(""); if (value === "tailscale_funnel") { setDcr(true); if (!profile) setKeepSignedIn(true); } }} disabled={busy || profile !== null || geminiNamed} data={providerOptions} />}
      <p className="field-help">{simpleChatgpt ? c("chatgptCredentialsHelp") : tailscale ? c("tailscaleLongLivedHelp") : cloudflareTunnel ? c("cloudflareHelp") : p("tunnelCredentialHelp")}</p>
      {cloudflare && !persistentLocal && <Alert role="status"><p>{c("cloudflareEnvironment")}</p>{onSetup && <Button variant="default" onClick={() => { onClose(); onSetup(); }}>{c("connectGemini")}</Button>}</Alert>}
      {named && persistentLocal && <NamedRoute editing port={ingressPort} />}
      {canChooseHost && !simpleChatgpt && <fieldset className="connection-owner-choice">
        <legend>{c("connectionLifecycle")}</legend>
        <label data-selected={hostMode === "embedded"}>
          <input type="radio" name="host_mode" value="embedded" checked={hostMode === "embedded"} onChange={() => setHostMode("embedded")} disabled={busy} />
          <span><strong>{c("runWithServer")}</strong><small>{c("runWithServerHelp")}</small></span>
        </label>
        <label data-selected={hostMode === "standalone"}>
          <input type="radio" name="host_mode" value="standalone" checked={hostMode === "standalone"} onChange={() => setHostMode("standalone")} disabled={busy} />
          <span><strong>{c("separateTunnelService")}</strong><small>{c("separateTunnelServiceHelp")}</small></span>
        </label>
      </fieldset>}
      {persistentLocal && profile && <div className="connection-owner-summary" role="note"><strong>{c("connectionLifecycle")}</strong><span>{selectedOwner}</span><small>{c("lifecycleLockedHelp")}</small></div>}
      {!simpleChatgpt && <TextInput className="field-group" id="connection-profile-name" label={c("name")} aria-label={c("name")} name="name" value={name} onChange={event => setName(event.currentTarget.value)} required maxLength={160} disabled={busy} autoFocus />}
      {(!cloudflare || named) && <TextInput className="field-group" id="connection-profile-tunnel-id" label="Tunnel ID" aria-label="Tunnel ID" name="tunnel_id" value={tunnelId} onChange={event => setTunnelId(event.currentTarget.value)} required maxLength={256} pattern="(?:[A-Za-z0-9_]|-)+" spellCheck={false} autoCapitalize="none" autoFocus={simpleChatgpt} disabled={busy || identityLocked} description={identityLocked ? c("tunnelIdentityLocked") : undefined} />}
      {!cloudflare && <PasswordInput className="field-group" id="connection-profile-api-key" label="API key" aria-label="API key" name="api_key" value={apiKey} onChange={event => setApiKey(event.currentTarget.value)} required={!profile?.credential_present} maxLength={8192} autoComplete="new-password" spellCheck={false} disabled={busy} description={profile?.credential_present ? p("savedKey") : undefined} />}
      {named && <><TextInput label={c("publicOrigin")} aria-label={c("publicOrigin")} type="url" maxLength={2048} required value={publicOrigin} onChange={event => setPublicOrigin(event.currentTarget.value)} placeholder="https://mcp.example.com" disabled={busy} /><PasswordInput label={c("cloudflareToken")} aria-label={c("cloudflareToken")} value={cloudflareToken} onChange={event => setCloudflareToken(event.currentTarget.value)} required={!profile?.credential_present} maxLength={8192} autoComplete="new-password" disabled={busy} description={profile?.credential_present ? p("savedKey") : undefined} /></>}
      {named && persistentLocal && <Select
        label={c("tunnelProtocol")}
        aria-label={c("tunnelProtocol")}
        description={c("tunnelProtocolHelp")}
        value={protocol}
        allowDeselect={false}
        disabled={busy}
        data={[{ value: "auto", label: c("protocolAuto") }, { value: "http2", label: "HTTP/2" }, { value: "quic", label: "QUIC" }]}
        onChange={value => {
          if (value === "auto" || value === "http2" || value === "quic") setProtocol(value);
        }}
      />}
      {tailscale && <>
        <TextInput className="field-group" label={c("tailscaleOrigin")} aria-label={c("tailscaleOrigin")} type="url" required value={tailscaleOrigin} onChange={event => setTailscaleOrigin(event.currentTarget.value)} placeholder="https://computer.tailnet.ts.net" maxLength={2048} spellCheck={false} autoCapitalize="none" disabled={busy} />
        <Select className="field-group" label={c("tailscalePort")} aria-label={c("tailscalePort")} value={String(tailscalePort)} allowDeselect={false} disabled={busy} onChange={value => { if (value) setTailscalePort(Number(value)); }} data={FUNNEL_PORTS.map(port => ({ value: String(port), label: String(port) }))} />
      </>}
      {cloudflare && <Checkbox label={c("dcrLabel")} description={savedDcr && !dcr ? c("dcrDisable") : c("dcrHelp")} checked={dcr} onChange={event => setDcr(event.currentTarget.checked)} disabled={busy} />}
      {cloudflare && dcr && <Checkbox className="profile-checkbox" label={c("keepSignedIn")} description={c("keepSignedInHelp")} checked={keepSignedIn} onChange={event => setKeepSignedIn(event.currentTarget.checked)} disabled={busy} />}
      {providerKind === "cloudflare_named" && <p className="field-help">{c("namedLongLivedHelp")}</p>}
      {providerKind === "cloudflare_quick" && <p className="workspace-notice">{c("quickReauthorize")}</p>}
      {!simpleChatgpt && (cloudflare || !persistentLocal || hostMode === "embedded") && <Checkbox className="profile-checkbox" id="connection-profile-autostart" label={hostMode === "embedded" ? c("serverAutostart") : c("autostart")} checked={autostart} onChange={event => setAutostart(event.currentTarget.checked)} disabled={busy} />}
      {simpleChatgpt && <details className="connection-details"><summary>{t("first.advanced")}</summary>
        <TextInput className="field-group" id="connection-profile-name" label={c("name")} aria-label={c("name")} name="name" value={name} onChange={event => setName(event.currentTarget.value)} required maxLength={160} disabled={busy} />
        <Checkbox className="profile-checkbox" id="connection-profile-autostart" label={hostMode === "embedded" ? c("serverAutostart") : c("autostart")} checked={autostart} onChange={event => setAutostart(event.currentTarget.checked)} disabled={busy} />
      </details>}
      {failure && <DesktopErrorAlert error={failure} disabled={busy} />}
      {failure?.code === "tunnel_revision_stale" && <p className="field-help">{c("staleConnection")}</p>}
      {failure?.code === "cloudflare_selection_conflict" && <p className="field-help">{c("otherCloudflareActive")}</p>}
      <div className="connection-actions"><Button type="submit" className="primary-button" disabled={busy || !name.trim() || (cloudflare && !persistentLocal) || ((!cloudflare || named) && !/^[A-Za-z0-9_-]+$/.test(tunnelId.trim())) || (!cloudflare && !profile?.credential_present && !apiKey.trim()) || (named && (!publicOrigin.trim().startsWith("https://") || (!profile?.credential_present && !cloudflareToken.trim()))) || (tailscale && !canonicalTailscale)}>{p("save")}</Button><Button type="button" className="secondary-button" variant="default" disabled={busy} onClick={onClose}>{p("cancel")}</Button></div>
    </form>
  </WorkspaceDialog>;
}
