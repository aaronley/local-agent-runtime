use super::*;
use crate::auth::{
    generate_oauth_access_token, generate_oauth_authorization_code, generate_oauth_refresh_token,
    hash_token, AuthEnvGuard,
};
use crate::runner_protocol::{
    RunnerCapabilities, RunnerPollRequest, RunnerProjectSummary, RunnerRegisterRequest,
};
use salvo::test::{RequestBuilder, ResponseExt, TestClient};
use serde_json::Value;

const QUICK_ORIGIN_1: &str = "https://first.trycloudflare.com";
const QUICK_ORIGIN_2: &str = "https://second.trycloudflare.com";
const QUICK_ORIGIN_3: &str = "https://third.trycloudflare.com";
const NAMED_ORIGIN_1: &str = "https://named-one.example";
const NAMED_ORIGIN_2: &str = "https://named-two.example";
const CALLBACK: &str = "https://client.example/callback";

fn public_service(
    control: &Arc<CloudflareControl>,
    runtime: Arc<crate::tool_runtime::ToolRuntime>,
) -> Service {
    Service::new(CloudflareOwner::router(
        control.clone(),
        runtime,
        Arc::new(crate::oauth_http::AuthorizeSessionStore::new()),
        Arc::new(crate::server_shutdown::ShutdownCoordinator::default()),
    ))
}

fn control_service(control: &Arc<CloudflareControl>) -> Service {
    Service::new(
        Router::with_path("api/connections/cloudflare")
            .hoop(affix_state::inject(Some(control.clone())))
            .hoop(affix_state::inject(control.config.clone()))
            .hoop(affix_state::inject(control.db.clone()))
            .hoop(crate::AuthMiddleware)
            .post(cloudflare_control_handler),
    )
}

fn mcp_request(origin: &str, access: &str, method: &str, params: Value) -> RequestBuilder {
    TestClient::post(&format!("{origin}/mcp"))
        .bearer_auth(access)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
}

fn refresh_request(
    origin: &str,
    client_id: &str,
    client_secret: &str,
    refresh: &str,
) -> RequestBuilder {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ])
        .finish();
    TestClient::post(&format!("{origin}/oauth/token"))
        .add_header("content-type", "application/x-www-form-urlencoded", true)
        .body(body)
}

fn upsert_named_profile(
    root: &std::path::Path,
    origin: &str,
    configuration_id: &str,
    revision: u64,
) {
    let token_ref = "00000000-0000-4000-8000-000000000099";
    private_file(
        &root.join(format!("server/tunnels/named/tokens/{token_ref}")),
        b"named-token-fixture",
    );
    private_file(
        &root.join("server/tunnels/named/webcodex.env"),
        format!(
            "WEBCODEX_TUNNEL_PROFILE_ID=named\nWEBCODEX_TUNNEL_PROVIDER=cloudflare_named\nCLOUDFLARE_TUNNEL_TOKEN_REF={token_ref}\n"
        )
        .as_bytes(),
    );
    private_file(&root.join("server/tunnels/named/readiness.json"), b"{}");
    let catalog_path = root.join("tunnel.json");
    let mut profiles: Vec<Value> =
        serde_json::from_slice(&std::fs::read(&catalog_path).unwrap()).unwrap();
    profiles.retain(|item| item["profile_id"] != "named");
    profiles.push(json!({
        "profile_id": "named",
        "configuration_id": configuration_id,
        "provider": {
            "kind": "cloudflare_named",
            "public_origin": origin,
            "tunnel_id": "named-tunnel-id"
        },
        "name": "Named",
        "host_mode": "embedded",
        "autostart": false,
        "revision": revision,
        "runtime_revision": revision,
        "installed": false,
        "started": false
    }));
    private_file(&catalog_path, &serde_json::to_vec(&profiles).unwrap());
    sync_materializations(root);
}

fn upsert_tailscale_profile(
    root: &std::path::Path,
    origin: &str,
    funnel_port: u16,
    configuration_id: &str,
    revision: u64,
) {
    private_file(
        &root.join("server/tunnels/tailscale/webcodex.env"),
        b"WEBCODEX_TUNNEL_PROFILE_ID=tailscale\nWEBCODEX_TUNNEL_PROVIDER=tailscale_funnel\n",
    );
    private_file(&root.join("server/tunnels/tailscale/readiness.json"), b"{}");
    let catalog_path = root.join("tunnel.json");
    let mut profiles: Vec<Value> =
        serde_json::from_slice(&std::fs::read(&catalog_path).unwrap()).unwrap();
    profiles.retain(|item| item["profile_id"] != "tailscale");
    profiles.push(json!({
        "profile_id": "tailscale",
        "configuration_id": configuration_id,
        "provider": {
            "kind": "tailscale_funnel",
            "public_origin": origin,
            "funnel_port": funnel_port
        },
        "name": "Tailscale",
        "host_mode": "embedded",
        "autostart": false,
        "oauth_dynamic_registration_enabled": true,
        "revision": revision,
        "runtime_revision": revision,
        "installed": false,
        "started": false
    }));
    private_file(&catalog_path, &serde_json::to_vec(&profiles).unwrap());
    sync_materializations(root);
}

fn set_environment_owner(root: &std::path::Path, username: &str) {
    let env_path = root.join("environment.json");
    let mut env: Value = serde_json::from_slice(&std::fs::read(&env_path).unwrap()).unwrap();
    env["username"] = json!(username);
    private_file(&env_path, &serde_json::to_vec(&env).unwrap());
    sync_materializations(root);
}

fn activate_profile_fixture(
    control: &CloudflareControl,
    profile_id: &str,
    revision: u64,
    origin: &str,
) -> (PreparedIngress, PublicIngressEntry) {
    let standalone = control.profile(profile_id).unwrap().host_mode == TunnelHostMode::Standalone;
    let prepared = control
        .prepare(profile_id, revision, standalone, None, None)
        .unwrap();
    let mut guard = control.attempt.lock().unwrap();
    let attempt = guard.as_mut().unwrap();
    let mut entry = attempt.entry.clone().unwrap();
    if entry.origin != origin {
        entry = control
            .db
            .finalize_public_ingress_origin(&entry.fence(), origin)
            .unwrap()
            .unwrap();
    }
    assert!(control
        .db
        .set_public_ingress_admission(&entry.fence(), true)
        .unwrap());
    let entry = control
        .db
        .get_public_ingress_entry(&entry.entry_id)
        .unwrap()
        .unwrap();
    attempt.entry = Some(entry.clone());
    attempt.lifecycle = "running";
    attempt.network_ready = true;
    (prepared, entry)
}

struct IssuedTokens {
    client_id: String,
    client_secret: String,
    access_token: String,
    refresh_token: String,
}

fn issue_public_tokens(
    control: &CloudflareControl,
    entry: &PublicIngressEntry,
    scopes: &str,
) -> IssuedTokens {
    let provisioned = control
        .provision_oauth(
            &entry.profile_id,
            entry.process_generation,
            CALLBACK,
            scopes.split_whitespace().map(str::to_owned).collect(),
            true,
        )
        .unwrap();
    let client_id = provisioned["client_id"].as_str().unwrap().to_owned();
    let client_secret = provisioned["client_secret"].as_str().unwrap().to_owned();
    let now = chrono::Utc::now().timestamp();
    let raw_code = generate_oauth_authorization_code();
    let raw_access = generate_oauth_access_token();
    let raw_refresh = generate_oauth_refresh_token();
    let code = OAuthAuthorizationCodeRecord {
        id: uuid::Uuid::new_v4().to_string(),
        code_hash: hash_token(&raw_code),
        client_id: client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: entry.owner_user_id.clone(),
        user_id: Some(entry.owner_user_id.clone()),
        redirect_uri: CALLBACK.into(),
        scopes: scopes.into(),
        resource: Some(format!("{}/mcp", entry.origin)),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
        code_challenge_method: Some("S256".into()),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 600,
        used_at: None,
        revoked_at: None,
        admin_authority: false,
    };
    assert!(control
        .db
        .insert_public_ingress_oauth_authorization_code(&code, &code.code_hash, &entry.fence())
        .unwrap());
    let access = OAuthAccessTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&raw_access),
        client_id: client_id.clone(),
        subject_kind: code.subject_kind.clone(),
        subject_id: code.subject_id.clone(),
        user_id: code.user_id.clone(),
        scopes: scopes.into(),
        resource: code.resource.clone(),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 3600,
        revoked_at: None,
        last_used_at: None,
        admin_authority: false,
    };
    let refresh = OAuthRefreshTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&raw_refresh),
        client_id: client_id.clone(),
        subject_kind: code.subject_kind.clone(),
        subject_id: code.subject_id.clone(),
        user_id: code.user_id.clone(),
        scopes: scopes.into(),
        resource: code.resource.clone(),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 7200,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
        admin_authority: false,
    };
    assert!(control
        .db
        .exchange_oauth_authorization_code_for_tokens(
            Some(&entry.fence()),
            &code.code_hash,
            now,
            &access,
            &refresh,
        )
        .unwrap()
        .is_some());
    IssuedTokens {
        client_id,
        client_secret,
        access_token: raw_access,
        refresh_token: raw_refresh,
    }
}

#[tokio::test]
async fn quick_transient_disconnect_and_recovery_preserves_epoch_grants_and_rechecks_discovery() {
    let _env = AuthEnvGuard::auth_required();
    let fixture = Fixture::new();
    let control = &fixture.control;
    let catalog = control.root.join("tunnel.json");
    let mut profiles: Value = serde_json::from_slice(&std::fs::read(&catalog).unwrap()).unwrap();
    profiles[0]["oauth_dynamic_registration_enabled"] = json!(true);
    private_file(&catalog, &serde_json::to_vec(&profiles).unwrap());
    sync_materializations(&control.root);

    let (prepared, entry) = activate_quick_fixture(control, QUICK_ORIGIN_1);
    let tokens = issue_public_tokens(control, &entry, "runtime:read");
    let service = public_service(
        control,
        Arc::new(crate::tool_runtime::ToolRuntime::new_for_tests()),
    );

    // Mark discovery verified with a future next_check (simulating a recent check
    // or backoff window before a brief outage).
    {
        let mut guard = control.attempt.lock().unwrap();
        let attempt = guard.as_mut().unwrap();
        attempt.discovery_verified = Some(true);
        attempt.discovery_next_check = Instant::now() + Duration::from_secs(90);
    }
    assert!(control.status("quick").unwrap().registration_available);
    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_1,
            &tokens.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );

    // Transient forwarding failure within the same process & generation.
    {
        let mut guard = control.attempt.lock().unwrap();
        guard.as_mut().unwrap().observe_forwarding(false);
    }
    let disconnected = control.status("quick").unwrap();
    assert_eq!(disconnected.lifecycle, "disconnected");
    assert_eq!(
        disconnected.reason_code.as_deref(),
        Some("network_disconnected")
    );
    assert_eq!(disconnected.process_generation, prepared.process_generation);
    assert!(!disconnected.registration_available);
    let entry_during_outage = control
        .db
        .get_public_ingress_entry(&entry.entry_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        entry_during_outage.auth_epoch, entry.auth_epoch,
        "transient disconnect must not rotate Quick auth_epoch"
    );
    assert!(entry_during_outage.admission_open);

    // Forwarding recovers within the same generation.
    {
        let mut guard = control.attempt.lock().unwrap();
        let attempt = guard.as_mut().unwrap();
        attempt.observe_forwarding(true);
        // Recovery must make discovery immediately eligible instead of stalling
        // behind the previous 90s schedule window.
        assert!(attempt.next_discovery_probe(Instant::now()).is_some());
    }
    let recovered = control.status("quick").unwrap();
    assert_eq!(recovered.lifecycle, "running");
    assert_eq!(recovered.process_generation, prepared.process_generation);
    assert_eq!(
        control
            .db
            .get_public_ingress_entry(&entry.entry_id)
            .unwrap()
            .unwrap()
            .auth_epoch,
        entry.auth_epoch
    );

    // Existing Quick access & refresh grants remain valid after transient recovery.
    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_1,
            &tokens.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );
    let refreshed = refresh_request(
        QUICK_ORIGIN_1,
        &tokens.client_id,
        &tokens.client_secret,
        &tokens.refresh_token,
    )
    .send(&service)
    .await;
    assert_eq!(refreshed.status_code, Some(StatusCode::OK));
}

#[tokio::test]
async fn quick_stop_and_process_exit_invalidate_old_grants_and_rotate_epoch() {
    let _env = AuthEnvGuard::auth_required();
    let fixture = Fixture::new();
    let control = &fixture.control;
    let service = public_service(
        control,
        Arc::new(crate::tool_runtime::ToolRuntime::new_for_tests()),
    );

    // 1) Explicit user Stop invalidates current Quick grants and rotates epoch.
    let (first, first_entry) = activate_quick_fixture(control, QUICK_ORIGIN_1);
    let first_tokens = issue_public_tokens(control, &first_entry, "runtime:read");
    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_1,
            &first_tokens.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );

    control
        .stop(
            "quick",
            &control.instance_id,
            first.process_generation,
            None,
        )
        .unwrap();
    let stopped = control.status("quick").unwrap();
    assert_eq!(stopped.lifecycle, "stopped");
    assert!(stopped.public_origin.is_none());
    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_1,
            &first_tokens.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::SERVICE_UNAVAILABLE)
    );

    let (second, second_entry) = activate_quick_fixture(control, QUICK_ORIGIN_2);
    assert!(second.process_generation > first.process_generation);
    assert!(second_entry.auth_epoch > first_entry.auth_epoch);
    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_2,
            &first_tokens.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        refresh_request(
            QUICK_ORIGIN_2,
            &first_tokens.client_id,
            &first_tokens.client_secret,
            &first_tokens.refresh_token,
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::BAD_REQUEST)
    );

    // 2) cloudflared child crash (cloudflare_process_exited) also invalidates grants.
    let second_tokens = issue_public_tokens(control, &second_entry, "runtime:read");
    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_2,
            &second_tokens.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );

    control
        .stop(
            "quick",
            &control.instance_id,
            second.process_generation,
            Some("cloudflare_process_exited"),
        )
        .unwrap();
    let crashed = control.status("quick").unwrap();
    assert_eq!(crashed.lifecycle, "error");
    assert_eq!(
        crashed.reason_code.as_deref(),
        Some("cloudflare_process_exited")
    );
    assert!(crashed.public_origin.is_none());

    let (third, third_entry) = activate_quick_fixture(control, QUICK_ORIGIN_3);
    assert!(third.process_generation > second.process_generation);
    assert!(third_entry.auth_epoch > second_entry.auth_epoch);
    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_3,
            &second_tokens.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        refresh_request(
            QUICK_ORIGIN_3,
            &second_tokens.client_id,
            &second_tokens.client_secret,
            &second_tokens.refresh_token,
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::BAD_REQUEST)
    );
}

#[tokio::test]
async fn named_restart_preserves_grants_while_origin_owner_or_incarnation_change_invalidates_them()
{
    let _env = AuthEnvGuard::auth_required();
    let fixture = Fixture::new();
    let control = &fixture.control;
    let config_id_1 = "00000000-0000-4000-8000-000000000011";
    let config_id_2 = "00000000-0000-4000-8000-000000000022";
    upsert_named_profile(&control.root, NAMED_ORIGIN_1, config_id_1, 1);

    let service = public_service(
        control,
        Arc::new(crate::tool_runtime::ToolRuntime::new_for_tests()),
    );

    // Initial Named activation + OAuth grant issuance.
    let (gen1, entry1) = activate_profile_fixture(control, "named", 1, NAMED_ORIGIN_1);
    let tokens1 = issue_public_tokens(control, &entry1, "runtime:read");
    assert_eq!(
        mcp_request(
            NAMED_ORIGIN_1,
            &tokens1.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );

    // 1) Normal restart with same origin, owner, and configuration incarnation preserves auth_epoch & grants.
    control
        .stop("named", &control.instance_id, gen1.process_generation, None)
        .unwrap();
    let (gen2, entry2) = activate_profile_fixture(control, "named", 1, NAMED_ORIGIN_1);
    assert!(gen2.process_generation > gen1.process_generation);
    assert_eq!(
        entry2.auth_epoch, entry1.auth_epoch,
        "Named restart with unchanged origin/owner/incarnation must preserve auth_epoch"
    );
    assert_eq!(
        mcp_request(
            NAMED_ORIGIN_1,
            &tokens1.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );
    let mut refreshed = refresh_request(
        NAMED_ORIGIN_1,
        &tokens1.client_id,
        &tokens1.client_secret,
        &tokens1.refresh_token,
    )
    .send(&service)
    .await;
    assert_eq!(refreshed.status_code, Some(StatusCode::OK));
    let rotated: Value = refreshed.take_json().await.unwrap();
    let access_after_restart = rotated["access_token"].as_str().unwrap().to_owned();
    let refresh_after_restart = rotated["refresh_token"].as_str().unwrap().to_owned();

    // 2) Origin change rotates auth_epoch and invalidates old grants.
    control
        .stop("named", &control.instance_id, gen2.process_generation, None)
        .unwrap();
    upsert_named_profile(&control.root, NAMED_ORIGIN_2, config_id_1, 2);
    let (gen3, entry3) = activate_profile_fixture(control, "named", 2, NAMED_ORIGIN_2);
    assert!(entry3.auth_epoch > entry2.auth_epoch);
    assert_eq!(
        mcp_request(
            NAMED_ORIGIN_2,
            &access_after_restart,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        refresh_request(
            NAMED_ORIGIN_2,
            &tokens1.client_id,
            &tokens1.client_secret,
            &refresh_after_restart,
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::BAD_REQUEST)
    );

    // 3) Owner change rotates auth_epoch and invalidates old grants.
    let tokens3 = issue_public_tokens(control, &entry3, "runtime:read");
    control
        .stop("named", &control.instance_id, gen3.process_generation, None)
        .unwrap();
    seed_user(&control.db, "owner-two");
    set_environment_owner(&control.root, "owner-two");
    let (gen4, entry4) = activate_profile_fixture(control, "named", 2, NAMED_ORIGIN_2);
    assert!(entry4.auth_epoch > entry3.auth_epoch);
    assert_eq!(
        mcp_request(
            NAMED_ORIGIN_2,
            &tokens3.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );

    // 4) Profile incarnation (configuration_id) replacement rotates auth_epoch even with same origin & owner.
    let tokens4 = issue_public_tokens(control, &entry4, "runtime:read");
    control
        .stop("named", &control.instance_id, gen4.process_generation, None)
        .unwrap();
    upsert_named_profile(&control.root, NAMED_ORIGIN_2, config_id_2, 3);
    let (_gen5, entry5) = activate_profile_fixture(control, "named", 3, NAMED_ORIGIN_2);
    assert!(entry5.auth_epoch > entry4.auth_epoch);
    assert_eq!(
        mcp_request(
            NAMED_ORIGIN_2,
            &tokens4.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
}

#[tokio::test]
async fn stale_callbacks_from_old_generation_or_server_instance_cannot_mutate_active_tunnel() {
    let fixture = Fixture::new();
    let control = &fixture.control;
    let service = control_service(control);

    let (first, _) = activate_quick_fixture(control, QUICK_ORIGIN_1);
    control
        .stop(
            "quick",
            &control.instance_id,
            first.process_generation,
            None,
        )
        .unwrap();
    let (second, second_entry) = activate_quick_fixture(control, QUICK_ORIGIN_2);
    let before = control.status("quick").unwrap();

    for stale_request in [
        // Stale generation on current server instance
        json!({
            "action": "heartbeat",
            "profile_id": "quick",
            "server_instance_id": control.instance_id,
            "process_generation": first.process_generation,
        }),
        json!({
            "action": "stop",
            "profile_id": "quick",
            "server_instance_id": control.instance_id,
            "process_generation": first.process_generation,
        }),
        json!({
            "action": "activate",
            "profile_id": "quick",
            "expected_revision": 1,
            "server_instance_id": control.instance_id,
            "process_generation": first.process_generation,
            "origin": QUICK_ORIGIN_1,
        }),
        // Stale server instance with current generation
        json!({
            "action": "heartbeat",
            "profile_id": "quick",
            "server_instance_id": "server-previous",
            "process_generation": second.process_generation,
        }),
        json!({
            "action": "stop",
            "profile_id": "quick",
            "server_instance_id": "server-previous",
            "process_generation": second.process_generation,
        }),
        json!({
            "action": "start",
            "profile_id": "quick",
            "expected_revision": 1,
            "server_instance_id": "server-previous",
        }),
    ] {
        let mut response = TestClient::post("http://127.0.0.1:8888/api/connections/cloudflare")
            .bearer_auth("private-bootstrap")
            .json(&stale_request)
            .send(&service)
            .await;
        assert_eq!(
            response.status_code,
            Some(StatusCode::CONFLICT),
            "stale request must be rejected: {stale_request}"
        );
        let body: Value = response.take_json().await.unwrap();
        assert_eq!(body["error"], "cloudflare_stale_attempt");
    }

    let after = control.status("quick").unwrap();
    assert_eq!(after.lifecycle, "running");
    assert_eq!(after.process_generation, before.process_generation);
    assert_eq!(after.public_origin.as_deref(), Some(QUICK_ORIGIN_2));
    assert_eq!(
        control
            .db
            .get_public_ingress_entry(&second_entry.entry_id)
            .unwrap(),
        Some(second_entry)
    );
}

#[tokio::test]
async fn disconnect_after_effectful_tool_call_preserves_outcome_unknown_without_replay() {
    let _env = AuthEnvGuard::auth_required();
    let fixture = Fixture::new();
    let control = &fixture.control;

    let runtime = Arc::new(
        crate::tool_runtime::ToolRuntime::new_for_tests_with_runner_registry(
            control.registry.clone(),
        ),
    );
    control
        .registry
        .register(RunnerRegisterRequest {
            owner: Some("owner".to_owned()),
            ..crate::test_support::runner_registration(
                "runner",
                "inst",
                RunnerCapabilities {
                    file_write: true,
                    apply_file_write: true,
                    ..Default::default()
                },
            )
        })
        .await
        .unwrap();
    crate::test_support::apply_project_inventory_snapshot(
        &control.registry,
        "runner",
        "inst",
        vec![RunnerProjectSummary {
            deferred_root_path: None,
            id: "demo".to_owned(),
            name: Some("demo".to_owned()),
            path: "/tmp/demo".to_owned(),
            allow_patch: true,
            kind: Some("repo".to_owned()),
            registration_source: None,
            description: None,
            hooks: Vec::new(),
            disabled: false,
            revision: None,
            root_fingerprint: None,
            registration_incarnation: Some(uuid::Uuid::new_v4().to_string()),
            lineage: None,
            git_branch: None,
            git_head: None,
            git_dirty: None,
            updated_at: 123,
            shell_profile: None,
        }],
    )
    .await;

    let (prepared, entry) = activate_quick_fixture(control, QUICK_ORIGIN_1);
    let tokens = issue_public_tokens(control, &entry, "runtime:read project:write");
    let service = Arc::new(public_service(control, runtime));

    let project = crate::tool_runtime::runner_project_runtime_id("runner", "demo");
    let call_service = service.clone();
    let access_for_call = tokens.access_token.clone();
    let call_task = tokio::spawn(async move {
        let mut response = mcp_request(
            QUICK_ORIGIN_1,
            &access_for_call,
            "tools/call",
            json!({
                "name": "edit_project_files",
                "arguments": {
                    "project": project,
                    "changes": [
                        {
                            "kind": "create",
                            "path": "effect.txt",
                            "content": "once\n"
                        }
                    ]
                }
            }),
        )
        .send(call_service.as_ref())
        .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        response.take_json::<Value>().await.unwrap()
    });

    // Wait until the effectful edit has been dispatched to the Runner.
    let dispatched = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(request) = control
                .registry
                .poll(RunnerPollRequest {
                    client_id: "runner".to_owned(),
                    runner_instance_id: "inst".to_owned(),
                })
                .await
                .unwrap()
            {
                break request;
            }
            assert!(
                Instant::now() < deadline,
                "edit_project_files was not dispatched"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    assert_eq!(dispatched.kind, "file_apply_text_edits");

    // Simulate forwarding outage + lost response waiter after effectful dispatch.
    {
        let mut guard = control.attempt.lock().unwrap();
        guard.as_mut().unwrap().observe_forwarding(false);
    }
    assert_eq!(
        control
            .registry
            .cancel_request_dispatch_state(&dispatched.request_id)
            .await,
        Some(true)
    );

    let reply = call_task.await.unwrap();
    let structured = &reply["result"]["structuredContent"];
    assert_eq!(structured["success"], json!(false));
    assert_eq!(
        structured["output"]["execution_state"],
        json!("outcome_unknown")
    );
    assert_eq!(
        structured["output"]["failure_kind"],
        json!("outcome_unknown")
    );
    assert!(
        !control.status("quick").unwrap().observed_tool_call,
        "an OutcomeUnknown tool call must never be reported as a successful tool call"
    );

    // Recover Cloudflare forwarding within the same generation and prove no replay occurs.
    {
        let mut guard = control.attempt.lock().unwrap();
        guard.as_mut().unwrap().observe_forwarding(true);
    }
    let recovered = control.status("quick").unwrap();
    assert_eq!(recovered.lifecycle, "running");
    assert_eq!(recovered.process_generation, prepared.process_generation);
    assert_eq!(
        control
            .db
            .get_public_ingress_entry(&entry.entry_id)
            .unwrap()
            .unwrap()
            .auth_epoch,
        entry.auth_epoch
    );
    assert!(
        control
            .registry
            .poll(RunnerPollRequest {
                client_id: "runner".to_owned(),
                runner_instance_id: "inst".to_owned(),
            })
            .await
            .unwrap()
            .is_none(),
        "Cloudflare forwarding recovery must never automatically replay an effectful tool call"
    );
    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_1,
            &tokens.access_token,
            "tools/list",
            json!({})
        )
        .send(service.as_ref())
        .await
        .status_code,
        Some(StatusCode::OK)
    );
}

#[tokio::test]
async fn reusable_dcr_survives_named_restart_and_invalidates_on_quick_epoch_rotation() {
    let _env = AuthEnvGuard::auth_required();
    let mut fixture = Fixture::new();
    let mut config = (*fixture.control.config).clone();
    config.oauth2.dcr_refresh_token_policy = crate::models::RefreshTokenPolicy::Reusable;
    Arc::get_mut(&mut fixture.control).unwrap().config = Arc::new(config);
    let control = &fixture.control;

    let config_id = "00000000-0000-4000-8000-000000000055";
    upsert_named_profile(&control.root, NAMED_ORIGIN_1, config_id, 1);
    let catalog_path = control.root.join("tunnel.json");
    let mut profiles: Vec<Value> =
        serde_json::from_slice(&std::fs::read(&catalog_path).unwrap()).unwrap();
    for item in &mut profiles {
        item["oauth_dynamic_registration_enabled"] = json!(true);
    }
    private_file(&catalog_path, &serde_json::to_vec(&profiles).unwrap());
    sync_materializations(&control.root);

    let service = public_service(
        control,
        Arc::new(crate::tool_runtime::ToolRuntime::new_for_tests()),
    );

    // 1) Named: DCR with Reusable policy keeps the same refresh token across repeated
    // refreshes AND across a normal Named restart with unchanged origin/owner/incarnation.
    let (named_gen1, named_entry1) = activate_profile_fixture(control, "named", 1, NAMED_ORIGIN_1);
    let mut reg_resp = TestClient::post(&format!("{NAMED_ORIGIN_1}/oauth/register"))
        .json(&json!({
            "redirect_uris": [CALLBACK],
            "client_name": "Gemini Named Reusable",
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "client_secret_post",
            "scope": "runtime:read"
        }))
        .send(&service)
        .await;
    assert_eq!(reg_resp.status_code, Some(StatusCode::CREATED));
    let reg: Value = reg_resp.take_json().await.unwrap();
    let named_client_id = reg["client_id"].as_str().unwrap().to_owned();
    let named_client_secret = reg["client_secret"].as_str().unwrap().to_owned();

    let now = chrono::Utc::now().timestamp();
    let named_refresh = generate_oauth_refresh_token();
    let named_code = generate_oauth_authorization_code();
    let named_access_init = generate_oauth_access_token();
    let code_rec = OAuthAuthorizationCodeRecord {
        id: uuid::Uuid::new_v4().to_string(),
        code_hash: hash_token(&named_code),
        client_id: named_client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: named_entry1.owner_user_id.clone(),
        user_id: Some(named_entry1.owner_user_id.clone()),
        redirect_uri: CALLBACK.into(),
        scopes: "runtime:read".into(),
        resource: Some(format!("{NAMED_ORIGIN_1}/mcp")),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
        code_challenge_method: Some("S256".into()),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 600,
        used_at: None,
        revoked_at: None,
        admin_authority: false,
    };
    assert!(control
        .db
        .insert_public_ingress_oauth_authorization_code(
            &code_rec,
            &code_rec.code_hash,
            &named_entry1.fence()
        )
        .unwrap());
    let access_rec = OAuthAccessTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&named_access_init),
        client_id: named_client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: named_entry1.owner_user_id.clone(),
        user_id: Some(named_entry1.owner_user_id.clone()),
        scopes: "runtime:read".into(),
        resource: Some(format!("{NAMED_ORIGIN_1}/mcp")),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 3600,
        revoked_at: None,
        last_used_at: None,
        admin_authority: false,
    };
    let refresh_rec = OAuthRefreshTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&named_refresh),
        client_id: named_client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: named_entry1.owner_user_id.clone(),
        user_id: Some(named_entry1.owner_user_id.clone()),
        scopes: "runtime:read".into(),
        resource: Some(format!("{NAMED_ORIGIN_1}/mcp")),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 7200,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
        admin_authority: false,
    };
    assert!(control
        .db
        .exchange_oauth_authorization_code_for_tokens(
            Some(&named_entry1.fence()),
            &code_rec.code_hash,
            now,
            &access_rec,
            Some(&refresh_rec),
        )
        .unwrap()
        .is_some());

    let mut r1 = refresh_request(
        NAMED_ORIGIN_1,
        &named_client_id,
        &named_client_secret,
        &named_refresh,
    )
    .send(&service)
    .await;
    assert_eq!(r1.status_code, Some(StatusCode::OK));
    let r1_json: Value = r1.take_json().await.unwrap();
    assert_eq!(r1_json["refresh_token"], named_refresh);

    // Normal Named restart preserves epoch and reusable refresh token.
    control
        .stop(
            "named",
            &control.instance_id,
            named_gen1.process_generation,
            None,
        )
        .unwrap();
    let (named_gen2, named_entry2) = activate_profile_fixture(control, "named", 1, NAMED_ORIGIN_1);
    assert_eq!(named_entry2.auth_epoch, named_entry1.auth_epoch);

    let mut r2 = refresh_request(
        NAMED_ORIGIN_1,
        &named_client_id,
        &named_client_secret,
        &named_refresh,
    )
    .send(&service)
    .await;
    assert_eq!(r2.status_code, Some(StatusCode::OK));
    let r2_json: Value = r2.take_json().await.unwrap();
    assert_eq!(r2_json["refresh_token"], named_refresh);
    assert_eq!(
        mcp_request(
            NAMED_ORIGIN_1,
            r2_json["access_token"].as_str().unwrap(),
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );
    control
        .stop(
            "named",
            &control.instance_id,
            named_gen2.process_generation,
            None,
        )
        .unwrap();

    // 2) Quick: even with Reusable policy, stopping/restarting Quick rotates auth_epoch
    // and invalidates both the old access token and the old reusable refresh token.
    let (quick_gen1, quick_entry1) = activate_quick_fixture(control, QUICK_ORIGIN_1);
    let mut qreg_resp = TestClient::post(&format!("{QUICK_ORIGIN_1}/oauth/register"))
        .json(&json!({
            "redirect_uris": [CALLBACK],
            "client_name": "Gemini Quick Reusable",
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "client_secret_post",
            "scope": "runtime:read"
        }))
        .send(&service)
        .await;
    assert_eq!(qreg_resp.status_code, Some(StatusCode::CREATED));
    let qreg: Value = qreg_resp.take_json().await.unwrap();
    let q_client_id = qreg["client_id"].as_str().unwrap().to_owned();
    let q_client_secret = qreg["client_secret"].as_str().unwrap().to_owned();

    let q_refresh = generate_oauth_refresh_token();
    let q_code = generate_oauth_authorization_code();
    let q_access = generate_oauth_access_token();
    let q_code_rec = OAuthAuthorizationCodeRecord {
        id: uuid::Uuid::new_v4().to_string(),
        code_hash: hash_token(&q_code),
        client_id: q_client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: quick_entry1.owner_user_id.clone(),
        user_id: Some(quick_entry1.owner_user_id.clone()),
        redirect_uri: CALLBACK.into(),
        scopes: "runtime:read".into(),
        resource: Some(format!("{QUICK_ORIGIN_1}/mcp")),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
        code_challenge_method: Some("S256".into()),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 600,
        used_at: None,
        revoked_at: None,
        admin_authority: false,
    };
    assert!(control
        .db
        .insert_public_ingress_oauth_authorization_code(
            &q_code_rec,
            &q_code_rec.code_hash,
            &quick_entry1.fence()
        )
        .unwrap());
    let q_access_rec = OAuthAccessTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&q_access),
        client_id: q_client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: quick_entry1.owner_user_id.clone(),
        user_id: Some(quick_entry1.owner_user_id.clone()),
        scopes: "runtime:read".into(),
        resource: Some(format!("{QUICK_ORIGIN_1}/mcp")),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 3600,
        revoked_at: None,
        last_used_at: None,
        admin_authority: false,
    };
    let q_refresh_rec = OAuthRefreshTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&q_refresh),
        client_id: q_client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: quick_entry1.owner_user_id.clone(),
        user_id: Some(quick_entry1.owner_user_id.clone()),
        scopes: "runtime:read".into(),
        resource: Some(format!("{QUICK_ORIGIN_1}/mcp")),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 7200,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
        admin_authority: false,
    };
    assert!(control
        .db
        .exchange_oauth_authorization_code_for_tokens(
            Some(&quick_entry1.fence()),
            &q_code_rec.code_hash,
            now,
            &q_access_rec,
            Some(&q_refresh_rec),
        )
        .unwrap()
        .is_some());

    let mut qr1 = refresh_request(QUICK_ORIGIN_1, &q_client_id, &q_client_secret, &q_refresh)
        .send(&service)
        .await;
    assert_eq!(qr1.status_code, Some(StatusCode::OK));
    let qr1_json: Value = qr1.take_json().await.unwrap();
    assert_eq!(qr1_json["refresh_token"], q_refresh);

    control
        .stop(
            "quick",
            &control.instance_id,
            quick_gen1.process_generation,
            None,
        )
        .unwrap();
    let (_quick_gen2, quick_entry2) = activate_quick_fixture(control, QUICK_ORIGIN_2);
    assert!(quick_entry2.auth_epoch > quick_entry1.auth_epoch);

    assert_eq!(
        mcp_request(
            QUICK_ORIGIN_2,
            qr1_json["access_token"].as_str().unwrap(),
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    let mut rejected_refresh =
        refresh_request(QUICK_ORIGIN_2, &q_client_id, &q_client_secret, &q_refresh)
            .send(&service)
            .await;
    assert_eq!(rejected_refresh.status_code, Some(StatusCode::UNAUTHORIZED));
    let rejected_body: Value = rejected_refresh.take_json().await.unwrap();
    assert_eq!(rejected_body["error"], "invalid_client");
}

const TAILSCALE_ORIGIN_443: &str = "https://node.tailnet.ts.net";
const TAILSCALE_ORIGIN_8443: &str = "https://node.tailnet.ts.net:8443";

fn tailscale_preflight_entries(funnel_run_mode: &str) -> Vec<(&str, &str)> {
    vec![
        ("version_stdout", "1.70.0\n"),
        (
            "status_stdout",
            r#"{"BackendState":"Running","Self":{"Online":true,"DNSName":"node.tailnet.ts.net.","Capabilities":{"funnel":true}},"CertDomains":["node.tailnet.ts.net"]}"#,
        ),
        ("funnel_status_stdout", "{}"),
        ("serve_status_stdout", "{}"),
        ("funnel_run_mode", funnel_run_mode),
    ]
}

#[tokio::test]
async fn tailscale_restart_preserves_grants_while_origin_or_port_change_invalidates_them() {
    let _env = AuthEnvGuard::auth_required();
    let fixture = Fixture::new();
    let control = &fixture.control;
    let config_id = "00000000-0000-4000-8000-000000000066";
    upsert_tailscale_profile(&control.root, TAILSCALE_ORIGIN_443, 443, config_id, 1);
    let service = public_service(
        control,
        Arc::new(crate::tool_runtime::ToolRuntime::new_for_tests()),
    );

    let (gen1, entry1) = activate_profile_fixture(control, "tailscale", 1, TAILSCALE_ORIGIN_443);
    let tokens1 = issue_public_tokens(control, &entry1, "runtime:read");
    assert_eq!(
        mcp_request(
            TAILSCALE_ORIGIN_443,
            &tokens1.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );

    control
        .stop(
            "tailscale",
            &control.instance_id,
            gen1.process_generation,
            None,
        )
        .unwrap();
    let (gen2, entry2) = activate_profile_fixture(control, "tailscale", 1, TAILSCALE_ORIGIN_443);
    assert!(gen2.process_generation > gen1.process_generation);
    assert_eq!(entry2.auth_epoch, entry1.auth_epoch);
    assert_eq!(
        mcp_request(
            TAILSCALE_ORIGIN_443,
            &tokens1.access_token,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );
    let mut refreshed = refresh_request(
        TAILSCALE_ORIGIN_443,
        &tokens1.client_id,
        &tokens1.client_secret,
        &tokens1.refresh_token,
    )
    .send(&service)
    .await;
    assert_eq!(refreshed.status_code, Some(StatusCode::OK));
    let rotated: Value = refreshed.take_json().await.unwrap();
    let access_after_restart = rotated["access_token"].as_str().unwrap().to_owned();
    let refresh_after_restart = rotated["refresh_token"].as_str().unwrap().to_owned();

    control
        .stop(
            "tailscale",
            &control.instance_id,
            gen2.process_generation,
            None,
        )
        .unwrap();
    upsert_tailscale_profile(&control.root, TAILSCALE_ORIGIN_8443, 8443, config_id, 2);
    let (_gen3, entry3) = activate_profile_fixture(control, "tailscale", 2, TAILSCALE_ORIGIN_8443);
    assert!(entry3.auth_epoch > entry2.auth_epoch);
    assert_eq!(
        mcp_request(
            TAILSCALE_ORIGIN_8443,
            &access_after_restart,
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        refresh_request(
            TAILSCALE_ORIGIN_8443,
            &tokens1.client_id,
            &tokens1.client_secret,
            &refresh_after_restart,
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::BAD_REQUEST)
    );
}

#[tokio::test]
async fn tailscale_reusable_confidential_dcr_survives_restart_and_invalidates_on_port_change() {
    let _env = AuthEnvGuard::auth_required();
    let mut fixture = Fixture::new();
    let mut config = (*fixture.control.config).clone();
    config.oauth2.dcr_refresh_token_policy = crate::models::RefreshTokenPolicy::Reusable;
    Arc::get_mut(&mut fixture.control).unwrap().config = Arc::new(config);
    let control = &fixture.control;
    let config_id = "00000000-0000-4000-8000-000000000077";
    upsert_tailscale_profile(&control.root, TAILSCALE_ORIGIN_443, 443, config_id, 1);
    let service = public_service(
        control,
        Arc::new(crate::tool_runtime::ToolRuntime::new_for_tests()),
    );

    let (gen1, entry1) = activate_profile_fixture(control, "tailscale", 1, TAILSCALE_ORIGIN_443);
    let mut reg_resp = TestClient::post(&format!("{TAILSCALE_ORIGIN_443}/oauth/register"))
        .json(&json!({
            "redirect_uris": [CALLBACK],
            "client_name": "Tailscale Reusable",
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "client_secret_post",
            "scope": "runtime:read"
        }))
        .send(&service)
        .await;
    assert_eq!(reg_resp.status_code, Some(StatusCode::CREATED));
    let reg: Value = reg_resp.take_json().await.unwrap();
    let client_id = reg["client_id"].as_str().unwrap().to_owned();
    let client_secret = reg["client_secret"].as_str().unwrap().to_owned();
    let now = chrono::Utc::now().timestamp();
    let refresh = generate_oauth_refresh_token();
    let code = generate_oauth_authorization_code();
    let access = generate_oauth_access_token();
    let code_rec = OAuthAuthorizationCodeRecord {
        id: uuid::Uuid::new_v4().to_string(),
        code_hash: hash_token(&code),
        client_id: client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: entry1.owner_user_id.clone(),
        user_id: Some(entry1.owner_user_id.clone()),
        redirect_uri: CALLBACK.into(),
        scopes: "runtime:read".into(),
        resource: Some(format!("{TAILSCALE_ORIGIN_443}/mcp")),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
        code_challenge_method: Some("S256".into()),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 600,
        used_at: None,
        revoked_at: None,
        admin_authority: false,
    };
    assert!(control
        .db
        .insert_public_ingress_oauth_authorization_code(
            &code_rec,
            &code_rec.code_hash,
            &entry1.fence()
        )
        .unwrap());
    let access_rec = OAuthAccessTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&access),
        client_id: client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: entry1.owner_user_id.clone(),
        user_id: Some(entry1.owner_user_id.clone()),
        scopes: "runtime:read".into(),
        resource: Some(format!("{TAILSCALE_ORIGIN_443}/mcp")),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 3600,
        revoked_at: None,
        last_used_at: None,
        admin_authority: false,
    };
    let refresh_rec = OAuthRefreshTokenRecord {
        id: uuid::Uuid::new_v4().to_string(),
        token_hash: hash_token(&refresh),
        client_id: client_id.clone(),
        subject_kind: "managed_user".into(),
        subject_id: entry1.owner_user_id.clone(),
        user_id: Some(entry1.owner_user_id.clone()),
        scopes: "runtime:read".into(),
        resource: Some(format!("{TAILSCALE_ORIGIN_443}/mcp")),
        shared_key_hash: None,
        created_at: now,
        expires_at: now + 7200,
        revoked_at: None,
        last_used_at: None,
        rotated_from_id: None,
        admin_authority: false,
    };
    assert!(control
        .db
        .exchange_oauth_authorization_code_for_tokens(
            Some(&entry1.fence()),
            &code_rec.code_hash,
            now,
            &access_rec,
            Some(&refresh_rec),
        )
        .unwrap()
        .is_some());
    let mut r1 = refresh_request(TAILSCALE_ORIGIN_443, &client_id, &client_secret, &refresh)
        .send(&service)
        .await;
    assert_eq!(r1.status_code, Some(StatusCode::OK));
    let r1_json: Value = r1.take_json().await.unwrap();
    assert_eq!(r1_json["refresh_token"], refresh);

    control
        .stop(
            "tailscale",
            &control.instance_id,
            gen1.process_generation,
            None,
        )
        .unwrap();
    let (gen2, entry2) = activate_profile_fixture(control, "tailscale", 1, TAILSCALE_ORIGIN_443);
    assert_eq!(entry2.auth_epoch, entry1.auth_epoch);
    let mut r2 = refresh_request(TAILSCALE_ORIGIN_443, &client_id, &client_secret, &refresh)
        .send(&service)
        .await;
    assert_eq!(r2.status_code, Some(StatusCode::OK));
    let r2_json: Value = r2.take_json().await.unwrap();
    assert_eq!(r2_json["refresh_token"], refresh);
    assert_eq!(
        mcp_request(
            TAILSCALE_ORIGIN_443,
            r2_json["access_token"].as_str().unwrap(),
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::OK)
    );

    control
        .stop(
            "tailscale",
            &control.instance_id,
            gen2.process_generation,
            None,
        )
        .unwrap();
    upsert_tailscale_profile(&control.root, TAILSCALE_ORIGIN_8443, 8443, config_id, 2);
    let (_gen3, entry3) = activate_profile_fixture(control, "tailscale", 2, TAILSCALE_ORIGIN_8443);
    assert!(entry3.auth_epoch > entry2.auth_epoch);
    assert_eq!(
        mcp_request(
            TAILSCALE_ORIGIN_8443,
            r2_json["access_token"].as_str().unwrap(),
            "tools/list",
            json!({})
        )
        .send(&service)
        .await
        .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
    assert_eq!(
        refresh_request(TAILSCALE_ORIGIN_8443, &client_id, &client_secret, &refresh)
            .send(&service)
            .await
            .status_code,
        Some(StatusCode::UNAUTHORIZED)
    );
}

#[tokio::test]
async fn tailscale_foreground_child_exit_closes_admission_with_process_exited() {
    use crate::project_entry::tailscale_transport::test_support::{fake_tailscale, ENV_LOCK};
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    let fixture = Fixture::new();
    let control = &fixture.control;
    let config_id = "00000000-0000-4000-8000-000000000088";
    upsert_tailscale_profile(&control.root, TAILSCALE_ORIGIN_443, 443, config_id, 1);
    control
        .registry
        .register(RunnerRegisterRequest {
            owner: Some("owner".to_owned()),
            ..crate::test_support::runner_registration(
                "runner",
                "inst",
                RunnerCapabilities::default(),
            )
        })
        .await
        .unwrap();
    let (_directory, binary) = fake_tailscale(&tailscale_preflight_entries("exit_soon"));
    std::env::set_var("WEBCODEX_TAILSCALE_BIN", &binary);
    control.start("tailscale", 1, false, None, None).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let ended = loop {
        let status = control.status("tailscale").unwrap();
        if status.lifecycle == "error"
            && status.reason_code.as_deref() == Some("cloudflare_process_exited")
        {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "child exit was not observed: lifecycle={} reason={:?}",
            status.lifecycle,
            status.reason_code
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(ended.public_origin.is_none());
    assert_eq!(control.status("tailscale").unwrap().lifecycle, "error");
    std::env::remove_var("WEBCODEX_TAILSCALE_BIN");
}
