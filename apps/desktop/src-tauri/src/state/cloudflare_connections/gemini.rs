//! Interactive Desktop intent. Core owns the catalog and Server owns the process,
//! forwarding and OAuth discovery. Never infer success from saving the profile.
use super::*;
use webcodex_environment::{
    canonical_tailscale_origin, CloudflareProfileTarget, CloudflareTunnelProfileRequest,
    EnvironmentStore, NativeEnvironment, RefreshTokenPolicy, TailscaleFunnelPreflight,
    TunnelHostMode, TunnelProfileSnapshot, TunnelProvider, TAILSCALE_FUNNEL_PORTS,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeminiConnectionRequest {
    environment_id: String,
    profile: Option<SelectedProfile>,
    #[serde(default)]
    provider_preference: Option<String>,
    #[serde(default)]
    funnel_port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectedProfile {
    id: String,
    configuration_id: String,
    revision: u64,
}

impl AppState {
    pub async fn connect_gemini(
        &self,
        request: GeminiConnectionRequest,
    ) -> DesktopResult<DesktopStateSnapshot> {
        let (operation, cancel, mut core, baseline) = self
            .begin_operation(DesktopOperationKind::TunnelConfigUpdate, false)
            .await?;
        let result = async {
            cancel.check()?;
            if core.config.persistent_environment.as_deref() != Some(&request.environment_id)
                || !core.config.topology.as_ref().is_some_and(|t| {
                    t.experience == Experience::Full
                        && matches!(t.server, ServerTopology::Local)
                        && matches!(t.runner, RunnerTopology::Local)
                })
            {
                return Err(requires_environment());
            }
            let store = environment::store()?;
            core.tunnel_config
                .ensure_persistent_catalog_compatible(&store)?;
            if !core.snapshot.readiness.runtime_ready {
                core.resume_environment(&cancel).await?;
            }
            cancel.check()?;
            let profile = prepare_profile(&store, &request).await?;
            core.publish_snapshot();
            let id = &profile.profile_id;
            let observed = self
                .cloudflare_connection(CloudflareConnectionRequest::Status {
                    profile_id: id.clone(),
                })
                .await?;
            let CloudflareConnectionResponse::Status(status) = observed else {
                return Err(unavailable());
            };
            if status.configured_revision != profile.revision
                || profile.configuration_id.as_deref() != Some(status.configuration_id.as_str())
            {
                return Err(stale_revision("cloudflare_start", id));
            }
            if matches!(status.lifecycle.as_str(), "stopped" | "error") {
                cancel.check()?;
                // A user-scoped standalone host has the same per-user cache.
                // Boot and system accounts continue to use installed tools only.
                if !matches!(profile.provider, TunnelProvider::TailscaleFunnel { .. })
                    && profile.host_mode == TunnelHostMode::Standalone
                    && profile.autostart
                {
                    let record = store
                        .load_environment()
                        .map_err(environment::desktop_error)?
                        .ok_or_else(requires_environment)?;
                    if record.environment_id != request.environment_id {
                        return Err(requires_environment());
                    }
                    if record.request.service_scope
                        == webcodex_environment::service::ServiceScope::User
                    {
                        if webcodex_environment::current_account()
                            .map_err(environment::desktop_error)?
                            .identity
                            != record.request.account.identity
                        {
                            return Err(requires_environment());
                        }
                        prepare_standalone_component(&core.adapter.binaries()?.webcodex, &cancel)
                            .await?;
                    }
                }
                // One mutation from a current observation; response loss never
                // causes a retry. The card subsequently polls only Status.
                self.cloudflare_connection(CloudflareConnectionRequest::Start {
                    profile_id: id.clone(),
                    server_instance_id: status.server_instance_id,
                    expected_revision: profile.revision,
                    expected_generation: status.process_generation,
                    expected_configuration_id: profile
                        .configuration_id
                        .clone()
                        .ok_or_else(requires_environment)?,
                })
                .await?;
            }
            core.get_state().await
        }
        .await;
        self.finish_operation(operation, cancel, core, baseline, result)
            .await
    }
}

async fn prepare_profile(
    store: &EnvironmentStore,
    request: &GeminiConnectionRequest,
) -> DesktopResult<TunnelProfileSnapshot> {
    let record = store
        .load_environment()
        .map_err(environment::desktop_error)?
        .ok_or_else(requires_environment)?;
    if record.environment_id != request.environment_id
        || !record.request.local_server()
        || !record.request.local_runner()
    {
        return Err(requires_environment());
    }
    let catalog = webcodex_environment::tunnel_profile_snapshots(store)
        .map_err(environment::desktop_error)?;
    let preference = request.provider_preference.as_deref();
    if !matches!(
        preference,
        None | Some("tailscale_funnel" | "cloudflare_quick" | "cloudflare_named")
    ) {
        return Err(DesktopError::new(
            "tunnel_config_invalid",
            "This Gemini connection method is not supported",
            "Choose Tailscale Funnel, Cloudflare Quick, or a saved Cloudflare Named connection.",
        )
        .with_stage("cloudflare_preflight"));
    }
    let selected = match &request.profile {
        Some(target) => Some(
            catalog
                .iter()
                .find(|p| {
                    p.profile_id == target.id
                        && p.provider != TunnelProvider::Openai
                        && p.configuration_id.as_deref() == Some(&target.configuration_id)
                        && p.revision == target.revision
                })
                .ok_or_else(|| stale_revision("cloudflare_start", &target.id))?,
        ),
        None => None,
    };
    let default_id = match preference {
        Some("tailscale_funnel") => Some("gemini-tailscale"),
        None | Some("cloudflare_quick") => Some("gemini-quick"),
        _ => None,
    };
    let existing = selected.or_else(|| {
        default_id.and_then(|id| {
            catalog
                .iter()
                .find(|p| p.profile_id == id && p.provider != TunnelProvider::Openai)
        })
    });
    if let Some(preference) = preference {
        if let Some(profile) = existing {
            if !provider_preference_matches(preference, &profile.provider) {
                return Err(DesktopError::new(
                    "tunnel_binding_conflict",
                    "The selected connection uses a different connection method",
                    "Choose the matching saved connection or add a new one.",
                )
                .with_component(crate::error::ErrorComponent::Tunnel)
                .with_stage("cloudflare_preflight"));
            }
        } else if preference == "cloudflare_named" {
            return Err(DesktopError::new(
                "tunnel_profile_missing",
                "Choose a saved Cloudflare Named connection",
                "Select a saved Named connection, or create one under Other connection methods.",
            )
            .with_component(crate::error::ErrorComponent::Tunnel)
            .with_stage("cloudflare_preflight"));
        }
    }
    if let Some(profile) = existing {
        let changes_port = matches!(
            &profile.provider,
            TunnelProvider::TailscaleFunnel { funnel_port, .. }
                if request.funnel_port.is_some_and(|port| port != *funnel_port)
        );
        if profile.oauth_dynamic_registration_enabled && !changes_port {
            return Ok(profile.clone());
        }
    }
    let is_tailscale = preference == Some("tailscale_funnel")
        || existing.is_some_and(|p| matches!(p.provider, TunnelProvider::TailscaleFunnel { .. }));
    let provider = if is_tailscale {
        let preflight = tailscale_preflight(existing).await?;
        if !preflight.ready {
            return Err(tailscale_preflight_error(preflight.reason_code.as_deref()));
        }
        let preferred_port = request.funnel_port.or_else(|| {
            existing.and_then(|profile| match &profile.provider {
                TunnelProvider::TailscaleFunnel { funnel_port, .. } => Some(*funnel_port),
                _ => None,
            })
        });
        let chosen = preferred_port
            .or(preflight.recommended_port)
            .ok_or_else(|| tailscale_preflight_error(Some("tailscale_all_ports_occupied")))?;
        if !TAILSCALE_FUNNEL_PORTS.contains(&chosen) {
            return Err(tailscale_preflight_error(Some("tailscale_funnel_port")));
        }
        if !preflight.available_ports.contains(&chosen) {
            let code = if !preflight.allowed_ports.contains(&chosen) {
                "tailscale_funnel_port"
            } else {
                "tailscale_port_occupied"
            };
            return Err(tailscale_preflight_error(Some(code)));
        }
        let dns = preflight
            .dns_name
            .as_deref()
            .ok_or_else(|| tailscale_preflight_error(Some("tailscale_origin_mismatch")))?;
        let public_origin = canonical_tailscale_origin(dns, chosen)
            .map_err(|_| tailscale_preflight_error(Some("tailscale_origin_mismatch")))?;
        TunnelProvider::TailscaleFunnel {
            public_origin,
            funnel_port: chosen,
        }
    } else {
        existing.map_or(TunnelProvider::CloudflareQuick, |p| p.provider.clone())
    };
    let target = CloudflareProfileTarget {
        environment_id: request.environment_id.clone(),
        configuration_id: existing.and_then(|p| p.configuration_id.clone()),
    };
    // Create-only identity for the wizard default. Two concurrent first-time
    // connects cannot create two profiles of the same kind or adopt an intervening record.
    let id = existing.map_or(
        if is_tailscale {
            "gemini-tailscale"
        } else {
            "gemini-quick"
        },
        |p| p.profile_id.as_str(),
    );
    let host_mode = existing.map_or(TunnelHostMode::Embedded, |p| p.host_mode);
    let native = NativeEnvironment::new().map_err(environment::desktop_error)?;
    let result = native
        .configure_cloudflare_tunnel_profile(
            store,
            &CloudflareTunnelProfileRequest {
                profile_id: id,
                expected_target: Some(&target),
                expected_revision: existing.map(|p| p.revision),
                name: Some(existing.map_or("Gemini", |p| p.name.as_str())),
                provider,
                host_mode,
                autostart: existing.map_or_else(
                    || {
                        !catalog
                            .iter()
                            .any(|p| p.provider != TunnelProvider::Openai && p.autostart)
                    },
                    |p| p.autostart,
                ),
                oauth_dynamic_registration_enabled: Some(true),
                dcr_refresh_token_policy: dcr_refresh_token_policy_for(existing),
                token: None,
                ingress_port: None,
            },
        )
        .await
        .map_err(environment::desktop_error)?;
    Ok(result.profile)
}

fn dcr_refresh_token_policy_for(
    existing: Option<&TunnelProfileSnapshot>,
) -> Option<RefreshTokenPolicy> {
    // Editing an existing DCR profile preserves its saved policy. Only a new
    // profile or the first DCR enablement on a non-DCR profile defaults to Reusable.
    match existing {
        Some(profile) if profile.oauth_dynamic_registration_enabled => None,
        None | Some(_) => Some(RefreshTokenPolicy::Reusable),
    }
}

fn provider_preference_matches(preference: &str, provider: &TunnelProvider) -> bool {
    matches!(
        (preference, provider),
        ("tailscale_funnel", TunnelProvider::TailscaleFunnel { .. })
            | ("cloudflare_quick", TunnelProvider::CloudflareQuick)
            | ("cloudflare_named", TunnelProvider::CloudflareNamed { .. })
    )
}

async fn tailscale_preflight(
    existing: Option<&TunnelProfileSnapshot>,
) -> DesktopResult<TailscaleFunnelPreflight> {
    let target = existing
        .and_then(|profile| profile.ingress_port)
        .map(|port| format!("http://127.0.0.1:{port}"));
    tokio::task::spawn_blocking(move || {
        webcodex_environment::tailscale_funnel::preflight(target.as_deref())
    })
    .await
    .map_err(|_| tailscale_preflight_error(Some("tailscale_status_invalid")))
}

fn tailscale_preflight_error(reason_code: Option<&str>) -> DesktopError {
    let (code, message, next_action) = match reason_code {
        Some("tailscale_not_installed") => (
            "tailscale_not_installed",
            "Tailscale is not installed",
            "Install Tailscale and sign in, then re-check.",
        ),
        Some("tailscale_permission_denied") => (
            "tailscale_permission_denied",
            "Tailscale status could not be read",
            "Check Tailscale permissions, then re-check.",
        ),
        Some("tailscale_logged_out") => (
            "tailscale_logged_out",
            "Tailscale is not signed in",
            "Sign in to Tailscale and connect this device to your tailnet.",
        ),
        Some("tailscale_not_running") => (
            "tailscale_not_running",
            "Tailscale is not connected",
            "Start Tailscale and connect to your tailnet, then re-check.",
        ),
        Some("tailscale_https_disabled") => (
            "tailscale_https_disabled",
            "Tailscale HTTPS certificates are disabled",
            "Enable HTTPS certificates in your Tailscale admin console, then re-check.",
        ),
        Some("tailscale_funnel_unavailable") => (
            "tailscale_funnel_unavailable",
            "Tailscale Funnel is not available for this tailnet",
            "Enable Funnel in your Tailscale ACL policy, then re-check.",
        ),
        Some("tailscale_all_ports_occupied") => (
            "tailscale_all_ports_occupied",
            "All Tailscale Funnel ports are in use",
            "Free port 443, 8443, or 10000 in Tailscale, then re-check.",
        ),
        Some("tailscale_port_occupied") => (
            "tailscale_port_occupied",
            "The selected Tailscale Funnel port is already in use",
            "Choose an available port (8443 or 10000) or free the port in Tailscale.",
        ),
        Some("tailscale_funnel_port") => (
            "tailscale_funnel_port",
            "This Tailscale Funnel port is not available",
            "Choose port 443, 8443, or 10000.",
        ),
        Some("tailscale_origin_mismatch") => (
            "tailscale_origin_mismatch",
            "Tailscale Funnel address could not be verified",
            "Check the Tailscale DNS name and re-check.",
        ),
        _ => (
            "tailscale_status_invalid",
            "Tailscale status could not be read",
            "Check that Tailscale works on this device, then re-check.",
        ),
    };
    DesktopError::new(code, message, next_action)
        .with_component(crate::error::ErrorComponent::Tunnel)
        .with_stage("tailscale_preflight")
}

async fn prepare_standalone_component(
    cli: &std::path::Path,
    cancel: &CancellationContext,
) -> DesktopResult<()> {
    use crate::webcodex::cli::{run_json_until, CliCommandContext};
    let prepared: bool = run_json_until(
        cli,
        &[
            "environment".into(),
            "prepare-cloudflared".into(),
            "--json".into(),
        ],
        None,
        false,
        CliCommandContext::new("cloudflare_start", "prepare-cloudflared"),
        cancel,
        Deadline::after(std::time::Duration::from_secs(170)),
    )
    .await
    .map_err(|error| {
        let reason = error
            .diagnostic_ref()
            .and_then(|d| d.reason_code.as_deref());
        if let Some(
            code @ ("cloudflare_network_unavailable"
            | "cloudflare_download_failed"
            | "cloudflare_proxy_invalid"
            | "cloudflare_storage_unavailable"
            | "cloudflare_version_unsupported"
            | "cloudflare_platform_unsupported"
            | "cloudflare_verification_failed"
            | "cloudflare_extraction_failed"
            | "cloudflare_binary_unavailable"),
        ) = reason
        {
            DesktopError::new(
                code,
                "The Cloudflare component could not be prepared",
                "Review the component diagnostic and reconnect.",
            )
            .with_stage("cloudflare_start")
        } else {
            error
        }
    })?;
    if !prepared {
        return Err(unavailable());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gemini_request_accepts_additive_tailscale_fields_without_changing_legacy_payloads() {
        let legacy: GeminiConnectionRequest =
            serde_json::from_value(serde_json::json!({"environment_id":"env","profile":null}))
                .unwrap();
        assert_eq!(legacy.environment_id, "env");
        assert!(legacy.profile.is_none());
        assert!(legacy.provider_preference.is_none());
        assert!(legacy.funnel_port.is_none());

        let tailscale: GeminiConnectionRequest = serde_json::from_value(serde_json::json!({
            "environment_id":"env","profile":null,
            "provider_preference":"tailscale_funnel","funnel_port":8443
        }))
        .unwrap();
        assert_eq!(
            tailscale.provider_preference.as_deref(),
            Some("tailscale_funnel")
        );
        assert_eq!(tailscale.funnel_port, Some(8443));
        assert!(serde_json::from_value::<GeminiConnectionRequest>(serde_json::json!({
            "environment_id":"env","profile":null,"provider_preference":"tailscale_funnel","secret":"leak"
        }))
        .is_err());
    }

    #[test]
    fn gemini_provider_preferences_match_only_their_own_provider() {
        let tailscale = TunnelProvider::TailscaleFunnel {
            public_origin: "https://node.tailnet.ts.net".into(),
            funnel_port: 443,
        };
        let quick = TunnelProvider::CloudflareQuick;
        let named = TunnelProvider::CloudflareNamed {
            public_origin: "https://studio.example".into(),
            tunnel_id: "studio".into(),
            protocol: webcodex_environment::CloudflareProtocol::Auto,
        };
        assert!(provider_preference_matches("tailscale_funnel", &tailscale));
        assert!(!provider_preference_matches("cloudflare_quick", &tailscale));
        assert!(!provider_preference_matches("cloudflare_named", &tailscale));
        assert!(provider_preference_matches("cloudflare_quick", &quick));
        assert!(!provider_preference_matches("tailscale_funnel", &quick));
        assert!(provider_preference_matches("cloudflare_named", &named));
        assert!(!provider_preference_matches("cloudflare_quick", &named));
        assert!(!provider_preference_matches("tailscale_funnel", &TunnelProvider::Openai));
    }

    fn profile(
        oauth_dynamic_registration_enabled: bool,
        dcr_refresh_token_policy: RefreshTokenPolicy,
    ) -> TunnelProfileSnapshot {
        TunnelProfileSnapshot {
            oauth_dynamic_registration_enabled,
            dcr_refresh_token_policy,
            profile_id: "gemini-tailscale".into(),
            configuration_id: Some("configuration".into()),
            provider: TunnelProvider::CloudflareQuick,
            ingress_port: Some(12345),
            name: "Gemini".into(),
            tunnel_id: String::new(),
            credential_present: false,
            host_mode: TunnelHostMode::Embedded,
            autostart: true,
            revision: 1,
            installed: false,
            started: false,
        }
    }

    #[test]
    fn gemini_preserves_existing_dcr_policy_and_only_defaults_new_profiles() {
        let rotating = profile(true, RefreshTokenPolicy::Rotating);
        let reusable = profile(true, RefreshTokenPolicy::Reusable);
        let non_dcr = profile(false, RefreshTokenPolicy::Rotating);
        assert_eq!(dcr_refresh_token_policy_for(Some(&rotating)), None);
        assert_eq!(dcr_refresh_token_policy_for(Some(&reusable)), None);
        assert_eq!(
            dcr_refresh_token_policy_for(Some(&non_dcr)),
            Some(RefreshTokenPolicy::Reusable)
        );
        assert_eq!(
            dcr_refresh_token_policy_for(None),
            Some(RefreshTokenPolicy::Reusable)
        );
    }

    #[test]
    fn gemini_tailscale_preflight_errors_keep_actionable_safe_codes() {
        for reason in [
            "tailscale_not_installed",
            "tailscale_permission_denied",
            "tailscale_logged_out",
            "tailscale_not_running",
            "tailscale_https_disabled",
            "tailscale_funnel_unavailable",
            "tailscale_all_ports_occupied",
            "tailscale_port_occupied",
            "tailscale_funnel_port",
            "tailscale_origin_mismatch",
        ] {
            let error = tailscale_preflight_error(Some(reason));
            assert_eq!(error.code, reason);
            let diagnostic = error.diagnostic_ref().unwrap();
            assert_eq!(
                diagnostic.component,
                crate::error::ErrorComponent::Tunnel,
                "{reason}"
            );
            assert_eq!(diagnostic.stage.as_deref(), Some("tailscale_preflight"));
            let projected = serde_json::to_string(&error).unwrap();
            assert!(!projected.contains("stderr"), "{reason}");
            assert!(!projected.contains("Bearer"), "{reason}");
            assert!(!projected.contains("secret"), "{reason}");
        }
        let unknown = tailscale_preflight_error(None);
        assert_eq!(unknown.code, "tailscale_status_invalid");
        assert_eq!(
            unknown.diagnostic_ref().unwrap().stage.as_deref(),
            Some("tailscale_preflight")
        );
    }
}
