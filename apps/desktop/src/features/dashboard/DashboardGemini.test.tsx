import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DesktopMantineProvider } from "../../components/DesktopMantineProvider";
import { LocaleProvider } from "../../i18n/locale";
import type { CloudflareConnectionStatus, TunnelConnection } from "../../models/connections-tools";
import { EMPTY_MCP_PROVIDERS } from "../../models/connections-tools";
import type { DesktopState } from "../../models/topology";
import { connectionFixture, connectionSnapshot } from "../../test/connections-fixtures";
import { ACTIVE_PROFILE_PROBE_TIMEOUT_MS } from "../connection/useActiveGeminiProfile";
import { Dashboard } from "./Dashboard";

const api = vi.hoisted(() => ({ cloudflareConnection: vi.fn() }));
vi.mock("../../lib/desktop-api", () => ({ desktopApi: api }));
vi.mock("../workspace/WorkspaceContext", () => ({
  useWorkspace: () => ({ fleetStale: false, projects: [], sessions: [] }),
  projectName: (row: { name?: string }) => row.name ?? "Project",
}));

function wrap(content: React.ReactNode) {
  return <DesktopMantineProvider><LocaleProvider>{content}</LocaleProvider></DesktopMantineProvider>;
}

function element(current: DesktopState, onRefresh = vi.fn()) {
  return wrap(<Dashboard state={current} activity={[]} refreshing={false} onRefresh={onRefresh}
    onNavigate={vi.fn()} onConnection={vi.fn()} onStopQuickShare={vi.fn()} />);
}

function state(overrides: Partial<DesktopState> = {}): DesktopState {
  return {
    topology: { experience: "full", server: { kind: "local" }, runner: { kind: "local" }, exposure: { kind: "none" }, enrollment: { kind: "managed_pairing" } },
    project: { path: "/fixture", allowed_root: "/fixture", is_git_repository: true, runtime_project_id: "agent:fixture:project" },
    readiness: { runtime_ready: true, ready_for_chatgpt: false, server: "ready", runner: "ready", exposure: "local_ready", project: "ready", summary: "Ready", summary_kind: "runtime_ready_local_only", next_action: "", next_action_kind: "choose_connection" },
    openai_tunnel_config: { source: "file", tunnel_id_present: true, api_key_present: true, saved_tunnel_id: "tunnel_fixture", effective_tunnel_id: "tunnel_fixture" },
    activity_sequence: 0, openai_tunnel_configured: true, regular_tunnel_available: true, runtime_autostart: true, preferred_connection: "no_chat_gpt",
    tunnel_proxy: { mode: "auto", custom_url: null, effective_source: "direct", effective_proxy_present: false, system_proxy_detected: false },
    connections: connectionSnapshot(), mcp_providers: { ...EMPTY_MCP_PROVIDERS, profiles: [] },
    persistent_environment: "local",
    ...overrides,
  };
}

function quickProfile(overrides: Partial<TunnelConnection> = {}) {
  return connectionFixture({
    id: "gemini-quick", name: "Gemini Quick", autostart: true, revision: 2, credential_present: false, host_mode: "embedded",
    provider: { kind: "cloudflare_quick" }, oauth_dynamic_registration_enabled: true, ...overrides,
  });
}

function tailProfile(overrides: Partial<TunnelConnection> = {}) {
  return connectionFixture({
    id: "gemini-tailscale", name: "Gemini Tailscale", autostart: false, revision: 2, credential_present: false, host_mode: "embedded",
    provider: { kind: "tailscale_funnel", public_origin: "https://node.tailnet.ts.net", funnel_port: 443 },
    oauth_dynamic_registration_enabled: true, dcr_refresh_token_policy: "reusable", ...overrides,
  });
}

function openaiProfile() {
  return connectionFixture({ id: "chatgpt", name: "ChatGPT", provider: { kind: "openai" } });
}

function statusFor(profile: TunnelConnection, lifecycle: CloudflareConnectionStatus["lifecycle"]): CloudflareConnectionStatus {
  const publicOrigin = profile.provider?.kind === "tailscale_funnel" || profile.provider?.kind === "cloudflare_named"
    ? profile.provider.public_origin : "https://quick.example";
  return {
    profile_id: profile.id, configuration_id: profile.configuration_id ?? "cf-version", server_instance_id: "server", process_generation: 1,
    lifecycle, public_origin: publicOrigin, oauth_configured: false, observed_authorization: false, registration_available: true,
    configured_revision: profile.revision, applied_revision: profile.revision, local_target: "http://127.0.0.1:8900", reason_code: null,
  };
}

function geminiButton() {
  return screen.getByText("Gemini").closest("button")!;
}

beforeEach(() => {
  vi.resetAllMocks();
  localStorage.setItem("webcodex.desktop.locale", "en-US");
});

describe("Dashboard active Gemini profile detection", () => {
  it("resolves the running Tailscale profile over a stopped autostart profile without probing OpenAI", async () => {
    const openai = openaiProfile();
    const quick = quickProfile();
    const tail = tailProfile();
    let release!: () => void;
    const gate = new Promise<void>(resolve => { release = resolve; });
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => {
      await gate;
      if (request.profile_id === quick.id) return statusFor(quick, "stopped");
      if (request.profile_id === tail.id) return statusFor(tail, "running");
      throw new Error(`unexpected profile probe: ${request.profile_id}`);
    });
    render(element(state({ connections: connectionSnapshot(openai, quick, tail) })));
    const button = geminiButton();
    expect(button).toHaveTextContent("Checking…");
    expect(button).not.toHaveTextContent("Not connected");
    const observed: string[] = [];
    const observer = new MutationObserver(() => observed.push(button.textContent ?? ""));
    observer.observe(button, { childList: true, subtree: true, characterData: true });
    release();
    await waitFor(() => expect(button).toHaveTextContent("Connection ready"));
    observer.disconnect();
    expect(observed.length).toBeGreaterThan(0);
    expect(observed.some(text => text.includes("Connection ready"))).toBe(true);
    expect(observed.every(text => !text.includes("Not connected"))).toBe(true);
    expect(button).not.toHaveTextContent("Not connected");
    expect(screen.queryByText("Not connected")).toBeNull();
    expect(api.cloudflareConnection.mock.calls.some(([request]) => request.profile_id === openai.id)).toBe(false);
    const probed = new Set(api.cloudflareConnection.mock.calls.map(([request]) => request.profile_id));
    expect(probed).toEqual(new Set([quick.id, tail.id]));
  });

  it("shows Checking rather than Not connected while the initial multi-profile probe is pending", () => {
    const quick = quickProfile();
    const tail = tailProfile();
    api.cloudflareConnection.mockImplementation(() => new Promise<CloudflareConnectionStatus>(() => {}));
    const view = render(element(state({ connections: connectionSnapshot(quick, tail) })));
    const button = geminiButton();
    expect(button).toHaveTextContent("Checking…");
    expect(button).not.toHaveTextContent("Not connected");
    expect(button).not.toHaveTextContent("Needs attention");
    view.unmount();
  });

  it("transitions from Not connected to Connection ready when the tunnel starts and activity_sequence changes", async () => {
    const quick = quickProfile();
    const tail = tailProfile();
    let tailLifecycle: CloudflareConnectionStatus["lifecycle"] = "stopped";
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => {
      if (request.profile_id === quick.id) return statusFor(quick, "stopped");
      if (request.profile_id === tail.id) return statusFor(tail, tailLifecycle);
      throw new Error(`unexpected profile probe: ${request.profile_id}`);
    });
    const view = render(element(state({ connections: connectionSnapshot(quick, tail), activity_sequence: 0 })));
    const button = geminiButton();
    await waitFor(() => expect(button).toHaveTextContent("Not connected"));
    tailLifecycle = "running";
    view.rerender(element(state({ connections: connectionSnapshot(quick, tail), activity_sequence: 1 })));
    await waitFor(() => expect(button).toHaveTextContent("Connection ready"));
    expect(api.cloudflareConnection.mock.calls.filter(([request]) => request.profile_id === tail.id).length).toBeGreaterThan(1);
  });

  it("re-probes on Refresh without flashing Checking once the initial probe resolved", async () => {
    const quick = quickProfile();
    const tail = tailProfile();
    let tailLifecycle: CloudflareConnectionStatus["lifecycle"] = "stopped";
    let gate: Promise<void> | null = null;
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => {
      if (gate) await gate;
      if (request.profile_id === quick.id) return statusFor(quick, "stopped");
      if (request.profile_id === tail.id) return statusFor(tail, tailLifecycle);
      throw new Error(`unexpected profile probe: ${request.profile_id}`);
    });
    const onRefresh = vi.fn();
    render(element(state({ connections: connectionSnapshot(quick, tail) }), onRefresh));
    const button = geminiButton();
    await waitFor(() => expect(button).toHaveTextContent("Not connected"));
    tailLifecycle = "running";
    let release!: () => void;
    gate = new Promise<void>(resolve => { release = resolve; });
    const callsBefore = api.cloudflareConnection.mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    expect(onRefresh).toHaveBeenCalledOnce();
    await waitFor(() => expect(api.cloudflareConnection.mock.calls.length).toBeGreaterThan(callsBefore));
    expect(button).toHaveTextContent("Not connected");
    expect(button).not.toHaveTextContent("Checking…");
    release();
    await waitFor(() => expect(button).toHaveTextContent("Connection ready"));
  });

  it("prefers an error Gemini profile over a stopped autostart profile", async () => {
    const quick = quickProfile();
    const tail = tailProfile();
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => {
      if (request.profile_id === quick.id) return statusFor(quick, "stopped");
      if (request.profile_id === tail.id) return statusFor(tail, "error");
      throw new Error(`unexpected profile probe: ${request.profile_id}`);
    });
    render(element(state({ connections: connectionSnapshot(quick, tail) })));
    const button = geminiButton();
    await waitFor(() => expect(button).toHaveTextContent("Needs attention"));
    expect(button).not.toHaveTextContent("Not connected");
  });

  it("shows Not connected when every Gemini profile is stopped", async () => {
    const quick = quickProfile();
    const tail = tailProfile();
    api.cloudflareConnection.mockImplementation(async (request: { profile_id?: string }) => {
      if (request.profile_id === quick.id) return statusFor(quick, "stopped");
      if (request.profile_id === tail.id) return statusFor(tail, "stopped");
      throw new Error(`unexpected profile probe: ${request.profile_id}`);
    });
    render(element(state({ connections: connectionSnapshot(quick, tail) })));
    const button = geminiButton();
    await waitFor(() => expect(button).toHaveTextContent("Not connected"));
    expect(button).not.toHaveTextContent("Needs attention");
    const probed = new Set(api.cloudflareConnection.mock.calls.map(([request]) => request.profile_id));
    expect(probed).toEqual(new Set([quick.id, tail.id]));
  });

  it("does not invoke extra multi-profile probes for a single Gemini profile", async () => {
    const tail = tailProfile();
    api.cloudflareConnection.mockResolvedValue(statusFor(tail, "running"));
    render(element(state({ connections: connectionSnapshot(tail) })));
    const button = geminiButton();
    await waitFor(() => expect(button).toHaveTextContent("Connection ready"));
    expect(api.cloudflareConnection).toHaveBeenCalledTimes(1);
    expect(api.cloudflareConnection).toHaveBeenCalledWith({ action: "status", profile_id: tail.id });
  });

  it("never probes cloudflareConnection when there are no Gemini profiles", async () => {
    const openai = openaiProfile();
    api.cloudflareConnection.mockRejectedValue(new Error("should not probe"));
    render(element(state({ connections: connectionSnapshot(openai) })));
    const button = geminiButton();
    expect(button).toHaveTextContent("Not connected");
    expect(api.cloudflareConnection).not.toHaveBeenCalled();
  });

  it("recovers from a hung IPC status probe after the bounded timeout without sticking on Checking", async () => {
    vi.useFakeTimers();
    try {
      const quick = quickProfile();
      const tail = tailProfile();
      let quickHung = true;
      api.cloudflareConnection.mockImplementation((request: { profile_id?: string }) => {
        if (request.profile_id === quick.id && quickHung) return new Promise<CloudflareConnectionStatus>(() => {});
        if (request.profile_id === quick.id) return Promise.resolve(statusFor(quick, "stopped"));
        if (request.profile_id === tail.id) return Promise.resolve(statusFor(tail, "running"));
        return Promise.reject(new Error(`unexpected profile probe: ${request.profile_id}`));
      });
      const view = render(element(state({ connections: connectionSnapshot(quick, tail) })));
      const button = geminiButton();
      expect(button).toHaveTextContent("Checking…");
      await act(async () => {
        await vi.advanceTimersByTimeAsync(ACTIVE_PROFILE_PROBE_TIMEOUT_MS);
      });
      expect(button).toHaveTextContent("Connection ready");
      quickHung = false;
      const callsBefore = api.cloudflareConnection.mock.calls.length;
      fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(api.cloudflareConnection.mock.calls.length).toBeGreaterThan(callsBefore);
      expect(button).toHaveTextContent("Connection ready");
      view.unmount();
    } finally {
      vi.useRealTimers();
    }
  });
});
