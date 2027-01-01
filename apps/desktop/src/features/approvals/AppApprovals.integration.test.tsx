import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { DesktopState } from "../../models/topology";

const api = vi.hoisted(() => ({
  localOperatorApprovalAccess: vi.fn(),
  listHumanApprovals: vi.fn(),
  decideHumanApproval: vi.fn(),
  setDesktopLocale: vi.fn(),
  computerPermissions: vi.fn(),
  requestComputerPermission: vi.fn(),
  getState: vi.fn(),
  refresh: vi.fn(),
}));

const tauri = vi.hoisted(() => ({
  isTauri: vi.fn(() => false),
  invoke: vi.fn(),
}));

vi.mock("@tauri-apps/api/core", () => ({ invoke: tauri.invoke, isTauri: tauri.isTauri }));
vi.mock("../../lib/desktop-api", () => ({ desktopApi: api }));
vi.mock("../../hooks/useRuntimeUpdates", () => ({ useRuntimeUpdates: () => ({}) }));
vi.mock("../workspace/WorkspaceContext", () => ({
  WorkspaceProvider: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));
vi.mock("../dashboard/ReadinessBanner", () => ({ ReadinessBanner: () => null }));
vi.mock("../settings/AboutPanel", () => ({ UpdateBanner: () => null }));
vi.mock("../settings/ComputerPermissions", () => ({ ComputerPermissions: () => null }));
vi.mock("../onboarding/FirstRun", () => ({ FirstRun: () => null }));
vi.mock("../onboarding/FirstRunCompletion", () => ({ FirstRunCompletion: () => null }));
vi.mock("../dashboard/Dashboard", () => ({ Dashboard: () => null }));
vi.mock("../projects/ProjectsPanel", () => ({ ProjectsPanel: () => null }));
vi.mock("../connection/ConnectionPanel", () => ({ ConnectionPanel: () => null }));
vi.mock("../activity/ActivityPanel", () => ({ ActivityPanel: () => null }));
vi.mock("../extensions/ExtensionsPanel", () => ({ ExtensionsPanel: () => null }));
vi.mock("../console/RuntimeConsolePanel", () => ({ RuntimeConsolePanel: () => null }));
vi.mock("../settings/SettingsPanel", () => ({ SettingsPanel: () => null }));

vi.mock("../../hooks/useDesktopWorkspace", async () => {
  const React = await import("react");
  return {
    useDesktopWorkspace: () => {
      const [navigation, setNavigation] = React.useState<string>("home");
      const state = {
        topology: { experience: "full", server: { kind: "local" }, runner: { kind: "local" } },
        readiness: { server: "ready", runner: "ready", runtime_ready: true },
        activity_sequence: 0,
        openai_tunnel_configured: false,
        openai_tunnel_config: { configured: false },
        regular_tunnel_available: false,
        runtime_autostart: false,
        preferred_connection: "local",
        tunnel_proxy: { mode: "inherit" },
        configuration_issue: "fixture",
      } as unknown as DesktopState;
      return {
        state,
        activity: [],
        chatgptActivityQueryStatus: null,
        navigation,
        previousPage: "home",
        activityTarget: null,
        setNavigation,
        refreshing: false,
        preserveWorkspacePollDeadline: false,
        error: null,
        setError: vi.fn(),
        cancelSubmittingId: null,
        showSetup: false,
        setupOrigin: null,
        closeSetup: vi.fn(),
        setStartupAttempt: vi.fn(),
        mainRef: { current: null },
        commitState: vi.fn(),
        openSetup: vi.fn(),
        refresh: vi.fn(),
        resumeRuntime: vi.fn(),
        cancelCurrentOperation: vi.fn(),
        runStateOperation: vi.fn(),
      };
    },
  };
});

import App from "../../App";
import { LocaleProvider } from "../../i18n/locale";

const pendingApproval = {
  approval_id: "wc_appr_abcdefgh",
  status: "pending" as const,
  requester_principal: "agent_token:worker",
  project: "demo",
  tool_name: "run_shell",
  risk_class: "destructive_mutation" as const,
  action_summary: "run_shell demo",
  created_at: 100,
  expires_at: 4_000_000_000,
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("Desktop Approvals shell integration", () => {
  beforeEach(() => {
    api.localOperatorApprovalAccess.mockReset();
    api.listHumanApprovals.mockReset();
    api.decideHumanApproval.mockReset();
    api.setDesktopLocale.mockReset();
    tauri.isTauri.mockReset();
    tauri.isTauri.mockReturnValue(false);
    api.setDesktopLocale.mockResolvedValue(undefined);
    api.localOperatorApprovalAccess.mockResolvedValue({
      base_url: "http://127.0.0.1:8080",
      operator_token: "wc_op_test",
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.includes("/api/admin/approvals?status=pending")) {
          return jsonResponse([pendingApproval]);
        }
        if (url.includes("/approve") || url.includes("/deny")) {
          expect(init?.method).toBe("POST");
          expect((init?.headers as Record<string, string>)["X-WebCodex-Operator-Confirm"]).toBe("1");
          return jsonResponse({ ...pendingApproval, status: "approved" });
        }
        return jsonResponse({});
      }),
    );
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("navigates to Approvals, shows the pending badge, and approves the pending request", async () => {
    render(<LocaleProvider><App /></LocaleProvider>);
    const navButton = await waitFor(() => {
      const button = document.querySelector<HTMLButtonElement>('[data-webcodex-action="navigate-approvals"]');
      expect(button).toBeTruthy();
      return button as HTMLButtonElement;
    });
    await waitFor(() => expect(document.querySelector(".nav-badge")?.textContent).toBe("1"));
    fireEvent.click(navButton);
    await screen.findByText("run_shell");
    expect(screen.getByText("run_shell demo")).toBeVisible();
    fireEvent.click(document.querySelector<HTMLButtonElement>(".approvals-actions .primary-button") as HTMLButtonElement);
    await waitFor(() => expect(screen.queryByText("run_shell")).toBeNull());
    const fetchMock = fetch as unknown as ReturnType<typeof vi.fn>;
    expect(
      fetchMock.mock.calls.some(([input]) =>
        String(input).includes("/api/admin/approvals/wc_appr_abcdefgh/approve"),
      ),
    ).toBe(true);
  });

  it("uses Tauri IPC for approval listing and decisions when running in the Tauri WebView", async () => {
    tauri.isTauri.mockReturnValue(true);
    api.listHumanApprovals.mockResolvedValue([pendingApproval]);
    api.decideHumanApproval.mockResolvedValue({ ...pendingApproval, status: "approved" });
    const fetchMock = fetch as unknown as ReturnType<typeof vi.fn>;

    render(<LocaleProvider><App /></LocaleProvider>);
    const navButton = await waitFor(() => {
      const button = document.querySelector<HTMLButtonElement>('[data-webcodex-action="navigate-approvals"]');
      expect(button).toBeTruthy();
      return button as HTMLButtonElement;
    });
    await waitFor(() => expect(document.querySelector(".nav-badge")?.textContent).toBe("1"));
    fireEvent.click(navButton);
    await screen.findByText("run_shell");
    fireEvent.click(document.querySelector<HTMLButtonElement>(".approvals-actions .primary-button") as HTMLButtonElement);
    await waitFor(() => expect(screen.queryByText("run_shell")).toBeNull());

    expect(api.listHumanApprovals).toHaveBeenCalledWith("pending");
    expect(api.decideHumanApproval).toHaveBeenCalledWith("wc_appr_abcdefgh", "approve", null);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
