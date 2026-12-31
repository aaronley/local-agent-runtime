import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DesktopMantineProvider } from "../../components/DesktopMantineProvider";
import { LocaleProvider } from "../../i18n/locale";
import { connectionsToolsText } from "../../i18n/connections-tools";
import { extractSafeErrorDiagnostics, resolveDesktopError } from "../../lib/desktop-errors";
import type { CloudflareConnectionStatus, TailscaleFunnelPreflight, TunnelProfileRequest } from "../../models/connections-tools";
import { EMPTY_MCP_PROVIDERS } from "../../models/connections-tools";
import type { DesktopState } from "../../models/topology";
import { connectionFixture, connectionSnapshot } from "../../test/connections-fixtures";
import { selectOption } from "../../test/select-option";
import { ConnectionEditor } from "./ConnectionEditor";
import { CloudflareConnectionCard } from "./CloudflareConnectionCard";
import { ConnectionPanel } from "./ConnectionPanel";
import { GeminiConnections } from "./GeminiConnections";
import { defaultGeminiProfile, isGeminiProfile, selectActiveGeminiProfileId, verifiedPublicOrigin } from "./gemini-status";

const api = vi.hoisted(() => ({
  connectGemini: vi.fn(), saveTunnelProfile: vi.fn(), cloudflareConnection: vi.fn(),
  openDiagnosticResource: vi.fn(), tailscaleFunnelPreflight: vi.fn(), getState: vi.fn(),
  environmentServiceAction: vi.fn(), tunnelProfileAction: vi.fn(), diagnostics: vi.fn(),
}));
vi.mock("../../lib/desktop-api", () => ({ desktopApi: api }));
vi.mock("@tauri-apps/plugin-clipboard-manager", () => ({ writeText: vi.fn().mockResolvedValue(undefined) }));

function wrap(content: React.ReactNode) {
  return <DesktopMantineProvider><LocaleProvider>{content}</LocaleProvider></DesktopMantineProvider>;
}

function preflight(overrides: Partial<TailscaleFunnelPreflight> = {}): TailscaleFunnelPreflight {
  return {
    installed: true, version: "1.80.0", running: true, online: true, dns_name: "node.tailnet.ts.net",
    https_cert_ready: true, funnel_capability: true, allowed_ports: [443, 8443, 10000], occupied_ports: [],
    available_ports: [443, 8443, 10000], recommended_port: 443, recommended_origin: "https://node.tailnet.ts.net",
    ready: true, reason_code: null, ...overrides,
  };
}

function state(): DesktopState {
  return {
    topology: { experience: "full", server: { kind: "local" }, runner: { kind: "local" }, exposure: { kind: "none" }, enrollment: { kind: "managed_pairing" } },
    project: { path: "/fixture", allowed_root: "/fixture", is_git_repository: true, runtime_project_id: "agent:fixture:project" },
    readiness: { runtime_ready: true, ready_for_chatgpt: false, server: "ready", runner: "ready", exposure: "local_ready", project: "ready", summary: "Ready", summary_kind: "runtime_ready_local_only", next_action: "", next_action_kind: "choose_connection" },
    openai_tunnel_config: { source: "file", tunnel_id_present: true, api_key_present: true, saved_tunnel_id: "tunnel_fixture", effective_tunnel_id: "tunnel_fixture" },
    activity_sequence: 0, openai_tunnel_configured: true, regular_tunnel_available: true, runtime_autostart: true, preferred_connection: "no_chat_gpt",
    tunnel_proxy: { mode: "auto", custom_url: null, effective_source: "direct", effective_proxy_present: false, system_proxy_detected: false },
    connections: connectionSnapshot(), mcp_providers: { ...EMPTY_MCP_PROVIDERS, profiles: [] },
    persistent_environment: "local",
  };
}

const storedStatus: CloudflareConnectionStatus = {
  profile_id: "ts", configuration_id: "cf-version", server_instance_id: "server", process_generation: 1,
  lifecycle: "stopped", public_origin: "https://node.tailnet.ts.net", oauth_configured: false,
  observed_authorization: false, registration_available: true, configured_revision: 4, applied_revision: 4,
  local_target: "http://127.0.0.1:8900", reason_code: null,
};

beforeEach(() => {
  vi.resetAllMocks();
  localStorage.setItem("webcodex.desktop.locale", "en-US");
  api.tailscaleFunnelPreflight.mockResolvedValue(preflight());
  api.connectGemini.mockImplementation(async () => state());
  api.saveTunnelProfile.mockResolvedValue(state());
  api.cloudflareConnection.mockResolvedValue(storedStatus);
  api.environmentServiceAction.mockResolvedValue(state());
  api.tunnelProfileAction.mockResolvedValue(state());
});

describe("Tailscale Funnel Gemini connection UX", () => {
  it("shows live ready preflight and connects through connect_gemini with the chosen funnel port", async () => {
    render(wrap(<ConnectionPanel state={state()} onState={vi.fn()} onSettings={vi.fn()} />));
    expect(await screen.findByText("https://node.tailnet.ts.net")).toBeInTheDocument();
    const connect = await screen.findByRole("button", { name: "Connect with Tailscale Funnel" });
    fireEvent.click(connect);
    await waitFor(() => expect(api.connectGemini).toHaveBeenCalledExactlyOnceWith({
      environment_id: "local", profile: null, provider_preference: "tailscale_funnel", funnel_port: 443,
    }));
    expect(api.environmentServiceAction).not.toHaveBeenCalled();
    expect(api.saveTunnelProfile).not.toHaveBeenCalled();
  });

  it("shows an exact actionable preflight reason and re-checks on demand", async () => {
    api.tailscaleFunnelPreflight
      .mockResolvedValueOnce(preflight({ ready: false, https_cert_ready: false, recommended_port: null, recommended_origin: null, reason_code: "tailscale_https_disabled" }))
      .mockResolvedValueOnce(preflight());
    render(wrap(<ConnectionPanel state={state()} onState={vi.fn()} onSettings={vi.fn()} />));
    expect(await screen.findByText(/HTTPS certificates are disabled in Tailscale/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Connect with Tailscale Funnel" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Re-check" }));
    expect(await screen.findByRole("button", { name: "Connect with Tailscale Funnel" })).toBeEnabled();
    expect(api.tailscaleFunnelPreflight).toHaveBeenCalledTimes(2);
  });

  it("reports a preflight transport failure instead of a generic unavailable state", async () => {
    api.tailscaleFunnelPreflight.mockRejectedValueOnce(new Error("ipc failed"));
    render(wrap(<ConnectionPanel state={state()} onState={vi.fn()} onSettings={vi.fn()} />));
    expect(await screen.findByText("Could not check Tailscale Funnel. Re-check to try again.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Re-check" })).toBeEnabled();
    expect(screen.queryByText("Connection unavailable")).toBeNull();
  });

  it("surfaces port 443 conflict and connects with an available 8443 or 10000 port without overwriting 443", async () => {
    api.tailscaleFunnelPreflight.mockResolvedValue(preflight({
      occupied_ports: [443], available_ports: [8443, 10000], recommended_port: 8443,
      recommended_origin: "https://node.tailnet.ts.net:8443",
    }));
    render(wrap(<ConnectionPanel state={state()} onState={vi.fn()} onSettings={vi.fn()} />));
    expect(await screen.findByText(/Port 443 is already used by another Tailscale Funnel service/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Use port 8443" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Use port 10000" }));
    await waitFor(() => expect(api.connectGemini).toHaveBeenCalledExactlyOnceWith({
      environment_id: "local", profile: null, provider_preference: "tailscale_funnel", funnel_port: 10000,
    }));
  });

  it("keeps Quick and Named Cloudflare methods collapsed under Other connection methods", async () => {
    render(wrap(<ConnectionPanel state={state()} onState={vi.fn()} onSettings={vi.fn()} />));
    const summary = await screen.findByText("Other connection methods");
    expect(summary.closest("details")?.open).toBe(false);
    fireEvent.click(summary);
    fireEvent.click(screen.getByRole("button", { name: "Quick setup" }));
    await waitFor(() => expect(api.connectGemini).toHaveBeenCalledExactlyOnceWith({
      environment_id: "local", profile: null, provider_preference: "cloudflare_quick",
    }));
  });

  it("edits and saves a Tailscale Funnel profile with canonical ported origin and reusable refresh opt-in", async () => {
    let saved: TunnelProfileRequest | undefined;
    api.saveTunnelProfile.mockImplementation(async (request: TunnelProfileRequest) => { saved = structuredClone(request); return state(); });
    render(wrap(<ConnectionEditor profile={null} persistentLocal onState={vi.fn()} onClose={vi.fn()} />));
    selectOption(screen.getByRole("combobox", { name: "Connection provider" }), "tailscale_funnel");
    expect(screen.queryByLabelText("Tunnel ID")).toBeNull();
    expect(screen.queryByLabelText("API key")).toBeNull();
    expect(screen.queryByLabelText("Tunnel token")).toBeNull();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Gemini Tailscale" } });
    fireEvent.change(screen.getByLabelText("Tailscale Funnel address"), { target: { value: "https://host.tailnet.ts.net/" } });
    selectOption(screen.getByRole("combobox", { name: "Funnel port" }), "8443");
    expect(screen.getByRole("checkbox", { name: "Allow automatic OAuth client registration" })).toBeChecked();
    expect(screen.getByRole("checkbox", { name: "Keep Gemini signed in (reusable confidential refresh)" })).toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saved?.provider).toEqual({ kind: "tailscale_funnel", public_origin: "https://host.tailnet.ts.net:8443", funnel_port: 8443 }));
    expect(saved).toMatchObject({
      name: "Gemini Tailscale", tunnel_id: "", cloudflare_token: null, api_key: null,
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable", host_mode: "embedded",
    });
  });

  it("omits unchanged refresh policy on an existing Cloudflare edit", async () => {
    const profile = connectionFixture({ id: "cf", revision: 4, provider: { kind: "cloudflare_quick" }, oauth_dynamic_registration_enabled: true });
    render(wrap(<ConnectionEditor profile={profile} persistentLocal onState={vi.fn()} onClose={vi.fn()} />));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.saveTunnelProfile).toHaveBeenCalledOnce());
    expect(api.saveTunnelProfile.mock.calls[0][0]).not.toHaveProperty("dcr_refresh_token_policy");
    expect(api.saveTunnelProfile.mock.calls[0][0]).not.toHaveProperty("oauth_dynamic_registration_enabled");
  });

  it("adapts the connection card labels and restart action for Tailscale Funnel", async () => {
    const profile = connectionFixture({
      id: "ts", name: "Gemini Tailscale", revision: 4, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable", server_restart_required: true,
    });
    const restart = vi.fn();
    render(wrap(<CloudflareConnectionCard profile={profile} canStart busy={false} onEdit={vi.fn()} onDelete={vi.fn()} onRestartServer={restart} />));
    expect(screen.getByText("Tailscale Funnel")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Restart Server" }));
    expect(restart).toHaveBeenCalledOnce();
    expect(screen.queryByText(connectionsToolsText("en-US", "installCloudflared"))).toBeNull();
  });

  it("shows discovery pending rather than tailscale_status_invalid while Tailscale discovery verifies", async () => {
    const profile = connectionFixture({
      id: "ts-pending", name: "Gemini Tailscale", revision: 4, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockResolvedValue({
      ...storedStatus, profile_id: "ts-pending", lifecycle: "running", public_origin: "https://node.tailnet.ts.net",
      registration_available: false, configured_revision: 4, applied_revision: 4, reason_code: "cloudflare_discovery_pending",
    });
    render(wrap(<CloudflareConnectionCard profile={profile} canStart busy={false} onEdit={vi.fn()} onDelete={vi.fn()} />));
    await waitFor(() => expect(screen.getByText(/verifying HTTPS\/OAuth discovery/i)).toBeInTheDocument());
    expect(screen.queryByText(/Tailscale status could not be read/i)).toBeNull();
  });

  it("never tells Tailscale users to install cloudflared or configure Cloudflare routing", async () => {
    const profile = connectionFixture({
      id: "ts", name: "Gemini Tailscale", revision: 4, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockResolvedValue({
      ...storedStatus, profile_id: "ts", lifecycle: "running", public_origin: "https://node.tailnet.ts.net",
      configured_revision: 4, applied_revision: 4, registration_available: true, reason_code: "cloudflare_forwarding_mismatch",
    });
    render(wrap(<CloudflareConnectionCard ingressPort={8900} profile={profile} canStart busy={false} onEdit={vi.fn()} onDelete={vi.fn()} />));
    expect(await screen.findByText(connectionsToolsText("en-US", "tailscaleRouteHelp"))).toBeInTheDocument();
    expect(screen.queryByText(connectionsToolsText("en-US", "namedRouteHelp"))).toBeNull();
    expect(screen.queryByText(connectionsToolsText("en-US", "serviceUrl"))).toBeNull();
    expect(screen.queryByText(connectionsToolsText("en-US", "installCloudflared"))).toBeNull();
    expect(api.cloudflareConnection.mock.calls.every(([request]) => request.action === "status")).toBe(true);
  });

  it("allows starting a stopped Tailscale profile without a Cloudflare credential", async () => {
    const profile = connectionFixture({
      id: "ts", name: "Gemini Tailscale", revision: 4, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockResolvedValue({ ...storedStatus, profile_id: "ts", lifecycle: "stopped", configured_revision: 4, applied_revision: 4 });
    render(wrap(<CloudflareConnectionCard profile={profile} canStart busy={false} onEdit={vi.fn()} onDelete={vi.fn()} />));
    const start = await screen.findByRole("button", { name: connectionsToolsText("en-US", "startPublicTunnel") });
    expect(start).toBeEnabled();
  });

  it("prefers Tailscale Funnel in default selection and verifies its exact public origin", () => {
    const quick = connectionFixture({ id: "q", provider: { kind: "cloudflare_quick" }, oauth_dynamic_registration_enabled: true, autostart: false });
    const tail = connectionFixture({
      id: "ts", revision: 4, provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net:8443", funnel_port: 8443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable", autostart: false,
    });
    expect(defaultGeminiProfile([quick, tail])?.id).toBe("ts");
    const verified = { ...storedStatus, profile_id: "ts", lifecycle: "running" as const, configured_revision: 4, applied_revision: 4, registration_available: true, public_origin: "https://node.tailnet.ts.net:8443" };
    expect(verifiedPublicOrigin(tail, verified, true)).toBe("https://node.tailnet.ts.net:8443");
    expect(verifiedPublicOrigin(tail, { ...verified, public_origin: "https://other.tailnet.ts.net:8443" }, true)).toBeNull();
  });

  it("rejects an explicit mismatched port in a typed Tailscale URL and blocks programmatic submit", () => {
    render(wrap(<ConnectionEditor profile={null} persistentLocal onState={vi.fn()} onClose={vi.fn()} />));
    selectOption(screen.getByRole("combobox", { name: "Connection provider" }), "tailscale_funnel");
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Gemini Tailscale" } });
    fireEvent.change(screen.getByLabelText("Tailscale Funnel address"), { target: { value: "https://node.tailnet.ts.net:9999" } });
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    fireEvent.submit(save.closest("form")!);
    expect(api.saveTunnelProfile).not.toHaveBeenCalled();
  });

  it.each([
    {
      label: "starting",
      key: "tailscalePending" as const,
      status: { ...storedStatus, profile_id: "ts", lifecycle: "starting" as const, registration_available: false, configured_revision: 4, applied_revision: 4, reason_code: null },
    },
    {
      label: "cloudflare_discovery_pending",
      key: "tailscalePending" as const,
      status: { ...storedStatus, profile_id: "ts", lifecycle: "running" as const, registration_available: false, configured_revision: 4, applied_revision: 4, reason_code: "cloudflare_discovery_pending" },
    },
    {
      label: "cloudflare_start_failed",
      key: "tailscaleStartFailure" as const,
      status: { ...storedStatus, profile_id: "ts", lifecycle: "error" as const, registration_available: false, configured_revision: 4, applied_revision: 4, reason_code: "cloudflare_start_failed" },
    },
  ])("renders Tailscale-specific $label copy without Cloudflare wording", async ({ key, status: observed }) => {
    const profile = connectionFixture({
      id: "ts", name: "Gemini Tailscale", revision: 4, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockResolvedValue(observed);
    const { container } = render(wrap(<CloudflareConnectionCard profile={profile} canStart busy={false} onEdit={vi.fn()} onDelete={vi.fn()} onEnableRegistration={vi.fn()} />));
    expect(await screen.findByText(connectionsToolsText("en-US", key))).toBeInTheDocument();
    const clone = container.cloneNode(true) as HTMLElement;
    clone.querySelectorAll("code").forEach(code => code.remove());
    expect(clone.textContent ?? "").not.toMatch(/cloudflare/i);
  });

  it("renders Tailscale-specific standalone selection guidance without Cloudflare wording", async () => {
    const profile = connectionFixture({
      id: "ts", name: "Gemini Tailscale", revision: 4, credential_present: false, host_mode: "standalone", autostart: false,
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockResolvedValue({ ...storedStatus, profile_id: "ts", lifecycle: "stopped", configured_revision: 4, applied_revision: 4, reason_code: null });
    const { container } = render(wrap(<CloudflareConnectionCard profile={profile} canStart busy={false} onEdit={vi.fn()} onDelete={vi.fn()} />));
    expect(await screen.findByText(connectionsToolsText("en-US", "tailscaleSelectService"))).toBeInTheDocument();
    expect(container.textContent ?? "").not.toMatch(/cloudflare/i);
  });

  it("renders the HTTP 502 probe alert on a manual OAuth Tailscale card", async () => {
    const profile = connectionFixture({
      id: "ts", name: "Gemini Tailscale", revision: 4, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: false,
    });
    api.cloudflareConnection.mockResolvedValue({
      ...storedStatus, profile_id: "ts", lifecycle: "running", public_origin: "https://node.tailnet.ts.net",
      configured_revision: 4, applied_revision: 4, registration_available: true, reason_code: "cloudflare_probe_http_502",
    });
    render(wrap(<CloudflareConnectionCard profile={profile} canStart busy={false} onEdit={vi.fn()} onDelete={vi.fn()} />));
    expect(await screen.findByRole("alert")).toHaveTextContent("The forwarding probe returned HTTP 502. Check the tunnel and its local target.");
  });

  it("passes the local ingress target to Tailscale preflight so its own Funnel is not reported as occupied", async () => {
    render(wrap(<ConnectionPanel state={{ ...state(), connections: { ...connectionSnapshot(), cloudflare_ingress_port: 8900 } }} onState={vi.fn()} onSettings={vi.fn()} />));
    await waitFor(() => expect(api.tailscaleFunnelPreflight).toHaveBeenCalledWith("http://127.0.0.1:8900"));
  });

  it("selects gemini-tailscale over an earlier CLI Tailscale profile when connecting Tailscale", async () => {
    const cli = connectionFixture({
      id: "work", name: "CLI Tailscale", autostart: false, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://work.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    const quick = connectionFixture({
      id: "gemini-quick", name: "Gemini Quick", autostart: true, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "cloudflare_quick" }, oauth_dynamic_registration_enabled: true,
    });
    const tail = connectionFixture({
      id: "gemini-tailscale", name: "Gemini Tailscale", autostart: false, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => ({
      ...storedStatus, profile_id: request.profile_id ?? "ts", configuration_id: "cf-version", lifecycle: "stopped",
      public_origin: "https://node.tailnet.ts.net", registration_available: true, configured_revision: 2, applied_revision: 2, reason_code: null,
    }));
    render(wrap(<ConnectionPanel state={{ ...state(), connections: connectionSnapshot(cli, quick, tail) }} onState={vi.fn()} onSettings={vi.fn()} />));
    fireEvent.click(await screen.findByRole("button", { name: "Connect with Tailscale Funnel" }));
    expect(await screen.findByRole("heading", { name: "Gemini Tailscale" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "CLI Tailscale" })).toBeNull();
  });

  it("selects gemini-quick over an earlier CLI quick profile when switching from Tailscale", async () => {
    const cliQuick = connectionFixture({
      id: "work-quick", name: "CLI Quick", autostart: false, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "cloudflare_quick" }, oauth_dynamic_registration_enabled: true,
    });
    const quick = connectionFixture({
      id: "gemini-quick", name: "Gemini Quick", autostart: false, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "cloudflare_quick" }, oauth_dynamic_registration_enabled: true,
    });
    const tail = connectionFixture({
      id: "gemini-tailscale", name: "Gemini Tailscale", autostart: true, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => ({
      ...storedStatus, profile_id: request.profile_id ?? "ts", configuration_id: "cf-version", lifecycle: "stopped",
      registration_available: true, configured_revision: 2, applied_revision: 2, reason_code: null,
    }));
    render(wrap(<ConnectionPanel state={{ ...state(), connections: connectionSnapshot(cliQuick, quick, tail) }} onState={vi.fn()} onSettings={vi.fn()} />));
    expect(await screen.findByRole("heading", { name: "Gemini Tailscale" })).toBeInTheDocument();
    fireEvent.click(screen.getByText("Other connection methods"));
    fireEvent.click(screen.getByRole("button", { name: "Quick setup" }));
    expect(await screen.findByRole("heading", { name: "Gemini Quick" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "CLI Quick" })).toBeNull();
  });

  it("switches from the Tailscale card to an existing Cloudflare Named profile via fixed address", async () => {
    const tail = connectionFixture({
      id: "gemini-tailscale", name: "Gemini Tailscale", autostart: true, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    const namedProfile = connectionFixture({
      id: "gemini-named", name: "Gemini Named", autostart: false, revision: 3, credential_present: true, host_mode: "embedded",
      provider: { kind: "cloudflare_named", public_origin: "https://mcp.example.com", tunnel_id: "tunnel_named" },
      oauth_dynamic_registration_enabled: true,
    });
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => ({
      ...storedStatus, profile_id: request.profile_id ?? "ts", configuration_id: "cf-version", lifecycle: "stopped",
      registration_available: true, configured_revision: request.profile_id === "gemini-named" ? 3 : 2,
      applied_revision: request.profile_id === "gemini-named" ? 3 : 2, reason_code: null,
    }));
    render(wrap(<ConnectionPanel state={{ ...state(), connections: connectionSnapshot(tail, namedProfile) }} onState={vi.fn()} onSettings={vi.fn()} />));
    expect(await screen.findByRole("heading", { name: "Gemini Tailscale" })).toBeInTheDocument();
    fireEvent.click(screen.getByText("Other connection methods"));
    fireEvent.click(screen.getByRole("button", { name: "Use a fixed address" }));
    expect(await screen.findByRole("heading", { name: "Gemini Named" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Gemini Tailscale" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save" })).toBeNull();
  });

  it("opens the Named editor when switching from Tailscale with no existing Named profile", async () => {
    const tail = connectionFixture({
      id: "gemini-tailscale", name: "Gemini Tailscale", autostart: true, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockResolvedValue({
      ...storedStatus, profile_id: "gemini-tailscale", configuration_id: "cf-version", lifecycle: "stopped",
      registration_available: true, configured_revision: 2, applied_revision: 2, reason_code: null,
    });
    render(wrap(<ConnectionPanel state={{ ...state(), connections: connectionSnapshot(tail) }} onState={vi.fn()} onSettings={vi.fn()} />));
    expect(await screen.findByRole("heading", { name: "Gemini Tailscale" })).toBeInTheDocument();
    fireEvent.click(screen.getByText("Other connection methods"));
    fireEvent.click(screen.getByRole("button", { name: "Use a fixed address" }));
    expect(await screen.findByRole("button", { name: "Save" })).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: "Allow automatic OAuth client registration" })).toBeChecked();
  });

  it("classifies Gemini profiles and excludes OpenAI or legacy profiles", () => {
    const openai = connectionFixture({ id: "chatgpt", provider: { kind: "openai" } });
    const legacy = connectionFixture({ id: "legacy" });
    const quick = connectionFixture({ id: "quick", provider: { kind: "cloudflare_quick" } });
    const named = connectionFixture({ id: "named", provider: { kind: "cloudflare_named", public_origin: "https://mcp.example.com", tunnel_id: "tunnel_named" } });
    const tail = connectionFixture({ id: "ts", provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 } });
    expect(isGeminiProfile(openai)).toBe(false);
    expect(isGeminiProfile(legacy)).toBe(false);
    expect(isGeminiProfile(null)).toBe(false);
    expect(isGeminiProfile(undefined)).toBe(false);
    expect(isGeminiProfile(quick)).toBe(true);
    expect(isGeminiProfile(named)).toBe(true);
    expect(isGeminiProfile(tail)).toBe(true);
    expect(defaultGeminiProfile([openai, quick, tail])?.id).toBe("quick");
  });

  it("ranks active Gemini statuses running > starting > disconnected > error and ignores stopped lifecycles", () => {
    const quick = connectionFixture({ id: "quick", revision: 2, provider: { kind: "cloudflare_quick" } });
    const named = connectionFixture({ id: "named", revision: 2, provider: { kind: "cloudflare_named", public_origin: "https://mcp.example.com", tunnel_id: "tunnel_named" } });
    const tail = connectionFixture({ id: "ts", revision: 2, provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 } });
    const status = (profileId: string, lifecycle: CloudflareConnectionStatus["lifecycle"]): CloudflareConnectionStatus => ({
      ...storedStatus, profile_id: profileId, configuration_id: "cf-version", lifecycle, configured_revision: 2, applied_revision: 2,
    });
    const profiles = [quick, named, tail];
    expect(selectActiveGeminiProfileId(profiles, [status("quick", "error"), status("named", "disconnected"), status("ts", "running")])).toBe("ts");
    expect(selectActiveGeminiProfileId(profiles, [status("quick", "starting"), status("named", "running"), status("ts", "stopped")])).toBe("named");
    expect(selectActiveGeminiProfileId(profiles, [status("quick", "error"), status("named", "disconnected"), status("ts", "starting")])).toBe("ts");
    expect(selectActiveGeminiProfileId(profiles, [status("quick", "error"), status("named", "disconnected"), status("ts", "stopped")])).toBe("named");
    expect(selectActiveGeminiProfileId(profiles, [status("quick", "stopped"), status("named", "error"), status("ts", "stopped")])).toBe("named");
    expect(selectActiveGeminiProfileId(profiles, [status("quick", "stopped"), status("named", "stopped"), status("ts", "stopped")])).toBeNull();
    expect(selectActiveGeminiProfileId(profiles, [status("quick", "running"), status("named", "running"), status("ts", "running")])).toBe("quick");
    expect(selectActiveGeminiProfileId(profiles, [
      status("quick", "mystery" as CloudflareConnectionStatus["lifecycle"]), status("named", "stopped"), status("ts", "stopped"),
    ])).toBeNull();
  });

  it("fails closed on mismatched Gemini status identity, OpenAI candidates, and malformed statuses", () => {
    const quick = connectionFixture({ id: "quick", revision: 2, configuration_id: "cf-a", provider: { kind: "cloudflare_quick" } });
    const tail = connectionFixture({ id: "ts", revision: 2, configuration_id: "cf-b", provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 } });
    const unscoped = connectionFixture({ id: "unscoped", revision: 2, configuration_id: null, provider: { kind: "cloudflare_quick" } });
    const openai = connectionFixture({ id: "chatgpt", revision: 2, configuration_id: "cf-a", provider: { kind: "openai" } });
    const status = (profileId: string, lifecycle: CloudflareConnectionStatus["lifecycle"], configurationId = "cf-a"): CloudflareConnectionStatus => ({
      ...storedStatus, profile_id: profileId, configuration_id: configurationId, lifecycle, configured_revision: 2, applied_revision: 2,
    });
    expect(selectActiveGeminiProfileId([quick, tail], [status("ts", "running", "cf-b"), status("quick", "stopped", "cf-a")])).toBeNull();
    expect(selectActiveGeminiProfileId([quick, tail], [status("quick", "error", "cf-other"), status("ts", "running", "cf-other")])).toBeNull();
    expect(selectActiveGeminiProfileId([unscoped], [status("unscoped", "running", "anything")])).toBe("unscoped");
    expect(selectActiveGeminiProfileId([openai], [status("chatgpt", "running", "cf-a")])).toBeNull();
    expect(selectActiveGeminiProfileId([quick, tail], [null, undefined])).toBeNull();
    expect(selectActiveGeminiProfileId([quick, tail], [
      "running" as unknown as CloudflareConnectionStatus, 7 as unknown as CloudflareConnectionStatus,
    ])).toBeNull();
    expect(selectActiveGeminiProfileId([quick], [[] as unknown as CloudflareConnectionStatus])).toBeNull();
  });

  it("prefers the observed active profile over an autostart profile in default selection", () => {
    const quick = connectionFixture({
      id: "quick", name: "Gemini", autostart: true, oauth_dynamic_registration_enabled: true,
      provider: { kind: "cloudflare_quick" },
    });
    const tail = connectionFixture({
      id: "ts", name: "Gemini", autostart: false, oauth_dynamic_registration_enabled: true,
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
    });
    expect(defaultGeminiProfile([quick, tail], "ts")?.id).toBe("ts");
    expect(defaultGeminiProfile([quick, tail])?.id).toBe("quick");
  });

  it("selects the running Tailscale profile over a stopped autostart profile and labels options by provider", async () => {
    const quick = connectionFixture({
      id: "quick", name: "Gemini", autostart: true, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "cloudflare_quick" }, oauth_dynamic_registration_enabled: true,
    });
    const tail = connectionFixture({
      id: "ts", name: "Gemini", autostart: false, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => ({
      ...storedStatus,
      profile_id: request.profile_id ?? "ts",
      lifecycle: request.profile_id === "ts" ? "running" as const : "stopped" as const,
      public_origin: request.profile_id === "ts" ? "https://node.tailnet.ts.net" : "https://quick.example",
      registration_available: true, configured_revision: 2, applied_revision: 2, reason_code: null,
    }));
    const { container } = render(wrap(<GeminiConnections
      state={state()} profiles={[quick, tail]} busy={false} preparing={false} canStart
      onPrepare={vi.fn()} onNamed={vi.fn()} onRepair={vi.fn()} onEdit={vi.fn()} onDelete={vi.fn()} />));
    await waitFor(() => expect(container.querySelector('[data-tunnel-profile-id="ts"]')).not.toBeNull());
    expect(container.querySelector('[data-tunnel-profile-id="quick"]')).toBeNull();
    fireEvent.click(screen.getByText("Other connection methods"));
    const select = screen.getByRole("combobox", { name: connectionsToolsText("en-US", "chooseProfile") });
    const options = Array.from(select.querySelectorAll("option")).map(option => option.textContent);
    expect(options).toEqual([
      `Gemini · ${connectionsToolsText("en-US", "cloudflareQuick")}`,
      `Gemini · ${connectionsToolsText("en-US", "tailscaleFunnel")}`,
    ]);
  });

  it("keeps a manual saved-connection selection when activity_sequence changes trigger a background re-probe", async () => {
    const quick = connectionFixture({
      id: "quick", name: "Gemini", autostart: true, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "cloudflare_quick" }, oauth_dynamic_registration_enabled: true,
    });
    const tail = connectionFixture({
      id: "ts", name: "Gemini", autostart: false, revision: 2, credential_present: false, host_mode: "embedded",
      provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
      oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable",
    });
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => ({
      ...storedStatus, profile_id: request.profile_id ?? "ts", configuration_id: "cf-version",
      lifecycle: request.profile_id === "ts" ? "running" as const : "stopped" as const,
      public_origin: request.profile_id === "ts" ? "https://node.tailnet.ts.net" : "https://quick.example",
      registration_available: true, configured_revision: 2, applied_revision: 2, reason_code: null,
    }));
    const initial = state();
    const view = render(wrap(<GeminiConnections
      state={initial} profiles={[quick, tail]} busy={false} preparing={false} canStart
      onPrepare={vi.fn()} onNamed={vi.fn()} onRepair={vi.fn()} onEdit={vi.fn()} onDelete={vi.fn()} />));
    await waitFor(() => expect(view.container.querySelector('[data-tunnel-profile-id="ts"]')).not.toBeNull());
    fireEvent.click(screen.getByText("Other connection methods"));
    const select = screen.getByRole("combobox", { name: connectionsToolsText("en-US", "chooseProfile") });
    fireEvent.change(select, { target: { value: "quick" } });
    await waitFor(() => expect(view.container.querySelector('[data-tunnel-profile-id="quick"]')).not.toBeNull());
    expect(view.container.querySelector('[data-tunnel-profile-id="ts"]')).toBeNull();
    const tailCallsBefore = api.cloudflareConnection.mock.calls.filter(([request]) => request.profile_id === "ts").length;
    view.rerender(wrap(<GeminiConnections
      state={{ ...initial, activity_sequence: 1 }} profiles={[quick, tail]} busy={false} preparing={false} canStart
      onPrepare={vi.fn()} onNamed={vi.fn()} onRepair={vi.fn()} onEdit={vi.fn()} onDelete={vi.fn()} />));
    await waitFor(() => expect(api.cloudflareConnection.mock.calls.filter(([request]) => request.profile_id === "ts").length)
      .toBeGreaterThan(tailCallsBefore));
    expect(view.container.querySelector('[data-tunnel-profile-id="quick"]')).not.toBeNull();
    expect(view.container.querySelector('[data-tunnel-profile-id="ts"]')).toBeNull();
  });

  it("classifies cloudflare_already_active with active-connection guidance", () => {
    const error = {
      code: "cloudflare_already_active",
      message: "Another public connection is already running",
      next_action: "Stop the currently active public connection before starting this one.",
    };
    const diagnostics = extractSafeErrorDiagnostics(error);
    expect(diagnostics).toMatchObject({
      component: "tunnel", recoveryKind: "user_action", safeAction: "check_connection", retryAllowed: false,
    });
    const resolved = resolveDesktopError(error, key => key);
    expect(resolved.title).toBe("error.publicIngressActiveTitle");
    expect(resolved.action).toBe("error.publicIngressActiveAction");
    expect(resolved.secondaryAction).toBe("open_diagnostics");
    expect(resolved.diagnostics).toMatchObject({
      component: "tunnel", recoveryKind: "user_action", safeAction: "check_connection", retryAllowed: false,
    });
  });

  it("classifies Tailscale Funnel preflight failures with safe actionable errors", () => {
    const diagnostics = extractSafeErrorDiagnostics({ code: "tailscale_not_installed", message: "not installed", next_action: "Install Tailscale" });
    expect(diagnostics).toMatchObject({ component: "tunnel", recoveryKind: "user_action", safeAction: "check_connection", retryAllowed: false });
    expect(extractSafeErrorDiagnostics({ code: "tailscale_permission_denied", message: "denied", next_action: "Allow CLI" }))
      .toMatchObject({ component: "tunnel", recoveryKind: "manual_check", safeAction: "open_diagnostics", retryAllowed: false });
    const resolved = resolveDesktopError({
      code: "tailscale_https_disabled", message: "HTTPS disabled", next_action: "Enable HTTPS",
      diagnostic: { component: "tunnel", stage: "tailscale_preflight", reason_code: "tailscale_https_disabled", recovery_kind: "user_action", safe_action: "check_connection", retry_allowed: false },
    }, key => key);
    expect(resolved.title).toBe("error.tailscaleTitle");
    expect(resolved.action).toBe("error.tailscaleAction");
    expect(resolved.stageLabel).toBe("error.stage.tailscale_preflight");
  });
});
