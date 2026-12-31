import type { CloudflareConnectionStatus, TunnelConnection } from "../../models/connections-tools";
import type { ConnectionsToolsKey } from "../../i18n/connections-tools";

export function isTailscaleProfile(profile: TunnelConnection | null | undefined) {
  return profile?.provider?.kind === "tailscale_funnel";
}

export function tailscalePreflightMessageKey(reason: string | null | undefined): ConnectionsToolsKey {
  switch (reason) {
    case "tailscale_not_installed": return "tailscaleNotInstalled";
    case "tailscale_logged_out": return "tailscaleLoggedOut";
    case "tailscale_not_running": return "tailscaleNotRunning";
    case "tailscale_https_disabled": return "tailscaleHttpsDisabled";
    case "tailscale_funnel_unavailable": return "tailscaleFunnelUnavailable";
    case "tailscale_permission_denied": return "tailscalePermission";
    case "tailscale_all_ports_occupied": return "tailscaleAllPorts";
    case "tailscale_port_occupied": return "tailscalePortOccupied";
    case "tailscale_origin_mismatch": return "tailscaleOriginMismatch";
    case "tailscale_funnel_port": return "tailscalePortInvalid";
    default: return "tailscaleCheckFailed";
  }
}

export function defaultGeminiProfile(profiles: TunnelConnection[], activeProfileId?: string | null) {
  const candidates = profiles.filter(profile => profile.provider && profile.provider.kind !== "openai");
  return candidates.find(profile => activeProfileId != null && profile.id === activeProfileId)
    ?? candidates.find(profile => profile.autostart)
    ?? candidates.find(profile => profile.provider?.kind === "tailscale_funnel")
    ?? candidates.find(profile => profile.oauth_dynamic_registration_enabled)
    ?? candidates[0];
}

export function verifiedPublicOrigin(profile: TunnelConnection, status: CloudflareConnectionStatus | null, requireRegistration: boolean) {
  if (!status?.public_origin || status.lifecycle !== "running" || status.profile_id !== profile.id ||
      status.configuration_id !== profile.configuration_id || status.configured_revision !== profile.revision ||
      profile.server_restart_required || (requireRegistration && (!status.registration_available || status.applied_revision !== profile.revision))) return null;
  try {
    const url = new URL(status.public_origin);
    const exactOrigin = profile.provider?.kind !== "cloudflare_named" && profile.provider?.kind !== "tailscale_funnel" || profile.provider.public_origin === url.origin;
    if (url.protocol === "https:" && url.origin === status.public_origin && exactOrigin) return url.origin;
  } catch { /* A malformed observation supplies no public address. */ }
  return null;
}
