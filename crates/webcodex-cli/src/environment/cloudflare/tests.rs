use super::*;

fn input(args: &[&str]) -> Result<Input, String> {
    super::super::parse(
        &args
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>(),
    )
}
fn profile() -> CloudflareTunnelRuntimeProfile {
    CloudflareTunnelRuntimeProfile {
        oauth_dynamic_registration_enabled: false,
        dcr_refresh_token_policy: webcodex_environment::RefreshTokenPolicy::Rotating,
        profile_id: "quick".into(),
        configuration_id: "00000000-0000-4000-8000-000000000001".into(),
        provider: TunnelProvider::CloudflareQuick,
        host_mode: TunnelHostMode::Embedded,
        autostart: false,
        revision: 7,
        runtime_revision: 4,
        owner_username: "owner".into(),
        runner_client_id: Some("client-one".into()),
        ingress_port: 34567,
        local_target: "http://127.0.0.1:34567".into(),
        local_server_url: "http://127.0.0.1:34568".into(),
        bootstrap_token: Secret::new("private-bootstrap-fixture".into()),
        token_file: None,
        readiness_path: PathBuf::from("/private/readiness.json"),
    }
}

#[test]
fn cloudflare_protocol_is_closed_and_named_only() {
    for (arg, expected) in [
        ("auto", CloudflareProtocol::Auto),
        ("http2", CloudflareProtocol::Http2),
        ("quic", CloudflareProtocol::Quic),
    ] {
        assert_eq!(
            input(&[
                "configure-tunnel",
                "named",
                "--protocol",
                arg,
                "--expected-revision",
                "4"
            ])
            .unwrap()
            .protocol,
            Some(expected)
        );
    }
    for provider in ["cloudflare_quick", "openai"] {
        assert!(input(&[
            "configure-tunnel",
            "--provider",
            provider,
            "--protocol",
            "http2"
        ])
        .is_err());
    }
    assert!(input(&["cloudflare-start", "named", "--protocol", "quic"]).is_err());
    assert!(input(&["configure-tunnel", "--protocol", "http3"]).is_err());
    assert!(input(&[
        "configure-tunnel",
        "--protocol",
        "auto",
        "--protocol",
        "quic"
    ])
    .is_err());
}

#[test]
fn cloudflare_configuration_is_explicit_and_credential_inputs_are_files() {
    let named = input(&[
        "configure-tunnel",
        "named",
        "--provider",
        "cloudflare_named",
        "--public-origin",
        "https://mcp.example.com",
        "--tunnel-id",
        "tunnel-id",
        "--token-file",
        "private-token",
        "--host",
        "embedded",
        "--autostart",
        "false",
        "--expected-revision",
        "7",
        "--ingress-port",
        "34567",
        "--oauth-dcr",
        "true",
    ])
    .unwrap();
    assert_eq!(
        named.tunnel_provider,
        Some(ServerTunnelProvider::CloudflareNamed)
    );
    assert_eq!(named.autostart, Some(false));
    assert_eq!(named.oauth_dynamic_registration_enabled, Some(true));
    assert_eq!(named.expected_revision, Some(7));
    assert_eq!(named.ingress_port, Some(34567));
    for args in [
        vec![
            "configure-tunnel",
            "--provider",
            "cloudflare_quick",
            "--token-file",
            "secret",
        ],
        vec![
            "configure-tunnel",
            "--provider",
            "cloudflare_quick",
            "--public-origin",
            "https://stale.example.com",
        ],
        vec![
            "configure-tunnel",
            "--provider",
            "cloudflare_named",
            "--token",
            "literal-secret",
        ],
        vec![
            "configure-tunnel",
            "--provider",
            "cloudflare_named",
            "--credentials-file",
            "private.json",
            "--token-file",
            "token",
        ],
        vec!["configure-tunnel", "--ingress-port", "0"],
        vec!["cloudflare-status", "quick", "--oauth-dcr", "true"],
        vec!["configure-tunnel", "quick", "--oauth-dcr", "yes"],
        vec!["configure-tunnel", "--expected-revision", "0"],
        vec!["status", "--provider", "cloudflare_named"],
        vec!["cloudflare-oauth", "quick"],
        vec![
            "cloudflare-status",
            "quick",
            "--redirect-uri",
            "https://callback.example.com",
        ],
    ] {
        assert!(input(&args).is_err(), "{args:?}");
    }
}

#[test]
fn control_requests_bind_start_revision_and_stop_process_generation() {
    let profile = profile();
    let status = json!({"server_instance_id":"server-one","process_generation":42});
    let start = action_request(&profile, "start", Some(7), &status).unwrap();
    assert_eq!(start["expected_revision"], 7);
    assert_eq!(start["server_instance_id"], "server-one");
    let stop = action_request(&profile, "stop", None, &status).unwrap();
    assert_eq!(stop["process_generation"], 42);
    assert_eq!(stop["profile_id"], "quick");
    assert!(action_request(
        &profile,
        "stop",
        None,
        &json!({"server_instance_id":"server-one"})
    )
    .is_err());
    let serialized = serde_json::to_string(&start).unwrap();
    assert!(!serialized.contains("private-bootstrap-fixture"));
    assert!(!serialized.contains("/private"));
}

#[test]
fn oauth_scopes_are_bounded_and_identity_sources_do_not_silently_override() {
    let parsed = input(&[
        "cloudflare-oauth",
        "quick",
        "--redirect-uri",
        "https://callback.example.com",
        "--scopes",
        "[\"mcp\"]",
    ])
    .unwrap();
    assert_eq!(parsed.scopes, Some(vec!["mcp".into()]));
    assert!(input(&[
        "cloudflare-oauth",
        "quick",
        "--redirect-uri",
        "https://callback.example.com",
        "--scopes",
        "[1]"
    ])
    .is_err());
    assert!(one_value(Some("one"), Some("two"), None).is_err());
    assert_eq!(one_value(None, None, Some("saved")).unwrap(), "saved");
}

#[test]
fn oauth_replacement_requires_explicit_command_scoped_opt_in() {
    let status = json!({"server_instance_id":"server-one","process_generation":42});
    let args = [
        "cloudflare-oauth",
        "quick",
        "--redirect-uri",
        "https://callback.example.com",
    ];
    let normal = input(&args).unwrap();
    let request = oauth_request(&normal, "quick", &status).unwrap();
    assert_eq!(request["replace"], false);
    assert_eq!(request["server_instance_id"], "server-one");
    assert_eq!(request["process_generation"], 42);
    let mut replace_args = args.to_vec();
    replace_args.push("--replace");
    let replace = input(&replace_args).unwrap();
    let request = oauth_request(&replace, "quick", &status).unwrap();
    assert_eq!(request["replace"], true);
    assert_eq!(request["redirect_uri"], "https://callback.example.com");
    assert_eq!(request["profile_id"], "quick");
    assert_eq!(request["process_generation"], 42);
    for status in [
        json!({}),
        json!({"server_instance_id":"server-one"}),
        json!({"server_instance_id":"server-one","process_generation":0}),
        json!({"server_instance_id":"server-one","process_generation":-1}),
        json!({"server_instance_id":"server-one","process_generation":"42"}),
        json!({"server_instance_id":"server-one","process_generation":u64::MAX}),
        json!({"process_generation":42}),
    ] {
        assert!(oauth_request(&replace, "quick", &status).is_err());
    }
    replace_args.push("--replace");
    assert!(input(&replace_args).is_err());
    for command in [
        "configure-tunnel",
        "cloudflare-start",
        "cloudflare-status",
        "status",
    ] {
        assert!(input(&[command, "quick", "--replace"]).is_err());
    }
}

async fn read_control_request(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 4096, "control request too large");
            request.push(stream.read_u8().await.expect("incomplete control headers"));
        }
        let body_len = std::str::from_utf8(&request)
            .unwrap()
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map(|(_, value)| value.trim().parse::<usize>().unwrap())
            .unwrap_or(0);
        assert!(
            body_len <= 4096 - request.len(),
            "control request too large"
        );
        let header_len = request.len();
        request.resize(header_len + body_len, 0);
        stream
            .read_exact(&mut request[header_len..])
            .await
            .expect("incomplete control body");
        request
    })
    .await
    .expect("control request timed out")
}

#[tokio::test]
async fn control_fixture_waits_for_fragmented_headers_and_body() {
    use tokio::io::AsyncWriteExt;
    let (mut client, mut server) = tokio::io::duplex(128);
    client
        .write_all(b"POST / HTTP/1.1\r\nContent-Len")
        .await
        .unwrap();
    let mut read = Box::pin(read_control_request(&mut server));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), &mut read)
            .await
            .is_err()
    );
    client.write_all(b"gth: 4\r\n\r\nab").await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), &mut read)
            .await
            .is_err()
    );
    client.write_all(b"cd").await.unwrap();
    assert!(read.await.ends_with(b"abcd"));
}

#[tokio::test]
async fn rejected_control_never_echoes_response_credentials_or_follows_redirect() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let request = read_control_request(&mut socket).await;
        let request = String::from_utf8_lossy(&request);
        assert!(request.contains("POST /api/connections/cloudflare"));
        assert!(request
            .to_ascii_lowercase()
            .contains("authorization: bearer private-bootstrap-fixture"));
        let body = "private-response-credential";
        socket.write_all(format!("HTTP/1.1 302 Found\r\nLocation: http://{address}/credential-leak\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    });
    let mut profile = profile();
    profile.local_server_url = format!("http://{address}");
    let error = control(&profile, json!({"action":"status","profile_id":"quick"}))
        .await
        .unwrap_err();
    assert!(error.contains("rejected"));
    assert!(!error.contains("private-response-credential"));
    assert!(!error.contains("private-bootstrap-fixture"));
    server.await.unwrap();
}

#[tokio::test]
async fn control_restart_hint_requires_exact_bounded_unapplied_ingress_response() {
    use tokio::io::AsyncWriteExt;
    let restart = json!({
        "error": "cloudflare_ingress_not_applied",
        "next_action": "restart_server",
    })
    .to_string();
    for (status, body, expected) in [
        ("503 Service Unavailable", restart.clone(), INGRESS_RESTART_REQUIRED),
        ("503 Service Unavailable", json!({"error":"cloudflare_ingress_not_applied","next_action":"restart_server","message":"private-response-credential"}).to_string(), CONTROL_ACTION_REJECTED),
        ("502 Bad Gateway", restart.clone(), CONTROL_ACTION_REJECTED),
        ("503 Service Unavailable", json!({"error":"cloudflare_ingress_not_applied"}).to_string(), CONTROL_ACTION_REJECTED),
        ("503 Service Unavailable", json!({"error":"other","next_action":"restart_server"}).to_string(), CONTROL_ACTION_REJECTED),
        ("503 Service Unavailable", json!({"error":"cloudflare_ingress_not_applied","next_action":"other"}).to_string(), CONTROL_ACTION_REJECTED),
        ("503 Service Unavailable", "private-response-credential".into(), CONTROL_ACTION_REJECTED),
        ("503 Service Unavailable", format!("{restart}{}", " ".repeat(64 * 1024)), CONTROL_ACTION_REJECTED),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_control_request(&mut socket).await;
            socket.write_all(format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            ).as_bytes()).await.unwrap();
        });
        let mut profile = profile();
        profile.local_server_url = format!("http://{address}");
        let error = control(&profile, json!({"action":"status","profile_id":"quick"}))
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        assert!(!error.contains("private-response-credential"));
        assert!(!error.contains("private-bootstrap-fixture"));
        server.await.unwrap();
    }
}

#[cfg(unix)]
#[test]
fn named_credentials_require_private_file_and_parse_failures_do_not_echo_token() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("named.json");
    std::fs::write(
        &path,
        r#"{"tunnel_id":"id-one","token":"private-token-fixture"}"#,
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_named_credentials(&path).unwrap().tunnel_id.as_deref(),
        Some("id-one")
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_named_credentials(&path).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&path, r#"{"extra":"private-token-fixture"}"#).unwrap();
    let error = read_named_credentials(&path).err().unwrap();
    assert!(!error.contains("private-token-fixture"));
}

#[test]
fn successful_control_projects_only_typed_safe_status_and_explicit_oauth_issuance() {
    let profile = profile();
    let status = json!({"profile_id":"quick","server_instance_id":"server-one","process_generation":42,"lifecycle":"running","public_origin":"https://example.trycloudflare.com","oauth_configured":true,"observed_authorization":false,"configured_revision":7,"applied_revision":4,"local_target":"http://127.0.0.1:34567","reason_code":null,"bootstrap_token":"must-not-be-projected","client_secret":"must-not-be-projected"});
    let projected = project_response(&profile, "status", status.clone()).unwrap();
    let encoded = projected.to_string();
    assert!(!encoded.contains("must-not-be-projected"));
    let mut wrong = status;
    wrong["profile_id"] = "other".into();
    assert!(project_response(&profile, "status", wrong).is_err());
    let issued = project_response(&profile,"configure_oauth",json!({"client_id":"client-one","client_secret":"shown-once","already_configured":false,"bootstrap_token":"never-show"})).unwrap();
    assert_eq!(issued["client_secret"], "shown-once");
    assert!(!issued.to_string().contains("never-show"));
    let repeated = project_response(
        &profile,
        "configure_oauth",
        json!({"client_id":"client-one","client_secret":null,"already_configured":true}),
    )
    .unwrap();
    assert!(repeated["client_secret"].is_null());
    assert_eq!(repeated["already_configured"], true);
}

#[test]
fn human_status_guidance_distinguishes_quick_vs_named_and_disconnected_vs_ended() {
    let quick_provider = TunnelProvider::CloudflareQuick;
    let named_provider = TunnelProvider::CloudflareNamed {
        public_origin: "https://mcp.example.com".into(),
        tunnel_id: "named-id".into(),
        protocol: webcodex_environment::CloudflareProtocol::Auto,
    };
    let running_quick = json!({
        "profile_id": "trial",
        "server_instance_id": "server-one",
        "process_generation": 4,
        "lifecycle": "running",
        "public_origin": "https://fresh.trycloudflare.com",
        "oauth_configured": true,
        "observed_authorization": false,
        "configured_revision": 2,
        "applied_revision": 2,
        "local_target": "http://127.0.0.1:34567",
        "reason_code": null
    });
    // --json stays machine-readable JSON without prose.
    let raw_json = render(Some(&quick_provider), running_quick.clone(), true).unwrap();
    let parsed: Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(parsed["public_origin"], "https://fresh.trycloudflare.com");

    let quick_running_text = render(Some(&quick_provider), running_quick, false).unwrap();
    assert!(quick_running_text.contains("short-term development, trial, and diagnostics"));
    assert!(quick_running_text.contains("https://fresh.trycloudflare.com/mcp"));
    assert!(quick_running_text.contains("authorize again"));
    assert!(quick_running_text.contains("--provider cloudflare_named"));

    let quick_disconnected = json!({
        "profile_id": "trial",
        "server_instance_id": "server-one",
        "process_generation": 4,
        "lifecycle": "disconnected",
        "public_origin": "https://fresh.trycloudflare.com",
        "oauth_configured": true,
        "observed_authorization": true,
        "configured_revision": 2,
        "applied_revision": 2,
        "local_target": "http://127.0.0.1:34567",
        "reason_code": "network_disconnected"
    });
    let quick_disconnected_text = render(Some(&quick_provider), quick_disconnected, false).unwrap();
    assert!(!quick_disconnected_text.contains("MCP URL:"));
    assert!(quick_disconnected_text.contains("Waiting for network recovery preserves"));
    assert!(quick_disconnected_text.contains("Stopping or starting a new run will rotate"));

    let quick_exited = json!({
        "profile_id": "trial",
        "server_instance_id": "server-one",
        "process_generation": 4,
        "lifecycle": "error",
        "public_origin": null,
        "oauth_configured": true,
        "observed_authorization": false,
        "configured_revision": 2,
        "applied_revision": null,
        "local_target": "http://127.0.0.1:34567",
        "reason_code": "cloudflare_process_exited"
    });
    let quick_exited_text = render(Some(&quick_provider), quick_exited, false).unwrap();
    assert!(quick_exited_text.contains("previous Quick authorization is invalid"));
    assert!(quick_exited_text.contains("update the MCP URL and authorize again"));
    assert!(quick_exited_text.contains("cloudflare_process_exited"));

    let quick_rate_limited = json!({
        "profile_id": "trial",
        "server_instance_id": "server-one",
        "process_generation": 5,
        "lifecycle": "error",
        "public_origin": null,
        "oauth_configured": true,
        "observed_authorization": false,
        "configured_revision": 2,
        "applied_revision": null,
        "local_target": "http://127.0.0.1:34567",
        "reason_code": "cloudflare_quick_rate_limited"
    });
    let quick_rate_limited_text = render(Some(&quick_provider), quick_rate_limited, false).unwrap();
    assert!(quick_rate_limited_text.contains("cloudflare_quick_rate_limited"));
    assert!(quick_rate_limited_text.contains("HTTP 429"));
    assert!(quick_rate_limited_text.contains("--provider cloudflare_named"));

    let named_running = json!({
        "profile_id": "personal",
        "server_instance_id": "server-one",
        "process_generation": 9,
        "lifecycle": "running",
        "public_origin": "https://mcp.example.com",
        "oauth_configured": true,
        "observed_authorization": true,
        "configured_revision": 1,
        "applied_revision": 1,
        "local_target": "http://127.0.0.1:34567",
        "reason_code": null
    });
    let named_running_text = render(Some(&named_provider), named_running, false).unwrap();
    assert!(named_running_text.contains("recommended for long-lived connections"));
    assert!(named_running_text.contains("MCP URL: https://mcp.example.com/mcp"));
    assert!(named_running_text.contains("survive normal restarts"));
    assert!(named_running_text.contains("expiry and revocation still apply"));
}

#[test]
fn configure_summary_recommends_named_for_long_lived_and_marks_quick_short_term() {
    let quick_profile = webcodex_environment::TunnelProfileSnapshot {
        oauth_dynamic_registration_enabled: false,
        dcr_refresh_token_policy: webcodex_environment::RefreshTokenPolicy::Rotating,
        profile_id: "trial".into(),
        configuration_id: Some("00000000-0000-4000-8000-000000000001".into()),
        provider: TunnelProvider::CloudflareQuick,
        ingress_port: Some(34567),
        name: "Trial".into(),
        tunnel_id: String::new(),
        credential_present: false,
        host_mode: TunnelHostMode::Embedded,
        autostart: false,
        revision: 1,
        installed: false,
        started: false,
    };
    let quick_summary = format_configure_summary(
        "trial",
        &quick_profile,
        &webcodex_environment::TunnelConfigurationNextAction::RestartServer,
    );
    assert!(quick_summary.contains("short-term development, trial, and diagnostics"));
    assert!(quick_summary.contains("--provider cloudflare_named"));

    let named_profile = webcodex_environment::TunnelProfileSnapshot {
        provider: TunnelProvider::CloudflareNamed {
            public_origin: "https://mcp.example.com".into(),
            tunnel_id: "named-id".into(),
            protocol: webcodex_environment::CloudflareProtocol::Auto,
        },
        profile_id: "personal".into(),
        tunnel_id: "named-id".into(),
        credential_present: true,
        ..quick_profile
    };
    let named_summary = format_configure_summary(
        "personal",
        &named_profile,
        &webcodex_environment::TunnelConfigurationNextAction::RestartServer,
    );
    assert!(named_summary.contains("recommended for long-lived connections"));
    assert!(named_summary.contains("https://mcp.example.com"));
}

#[test]
fn tailscale_configure_parses_origin_port_policy_and_rejects_credentials_or_invalid_values() {
    let parsed = input(&[
        "configure-tunnel",
        "tailscale-demo",
        "--provider",
        "tailscale_funnel",
        "--public-origin",
        "https://node.tailnet.ts.net:8443",
        "--funnel-port",
        "8443",
        "--dcr-refresh-policy",
        "reusable",
        "--oauth-dcr",
        "true",
        "--host",
        "embedded",
    ])
    .unwrap();
    assert_eq!(
        parsed.tunnel_provider,
        Some(ServerTunnelProvider::TailscaleFunnel)
    );
    assert_eq!(
        parsed.public_origin.as_deref(),
        Some("https://node.tailnet.ts.net:8443")
    );
    assert_eq!(parsed.funnel_port, Some(8443));
    assert_eq!(
        parsed.dcr_refresh_token_policy,
        Some(webcodex_environment::RefreshTokenPolicy::Reusable)
    );
    assert_eq!(parsed.oauth_dynamic_registration_enabled, Some(true));

    let quick_policy = input(&[
        "configure-tunnel",
        "--provider",
        "cloudflare_quick",
        "--dcr-refresh-policy",
        "rotating",
    ])
    .unwrap();
    assert_eq!(
        quick_policy.dcr_refresh_token_policy,
        Some(webcodex_environment::RefreshTokenPolicy::Rotating)
    );

    for args in [
        vec![
            "configure-tunnel",
            "--provider",
            "tailscale_funnel",
            "--funnel-port",
            "9999",
        ],
        vec![
            "configure-tunnel",
            "--provider",
            "tailscale_funnel",
            "--tunnel-id",
            "forbidden",
        ],
        vec![
            "configure-tunnel",
            "--provider",
            "tailscale_funnel",
            "--token-file",
            "private-token",
        ],
        vec![
            "configure-tunnel",
            "--provider",
            "tailscale_funnel",
            "--credentials-file",
            "private.json",
        ],
        vec![
            "configure-tunnel",
            "--provider",
            "cloudflare_quick",
            "--funnel-port",
            "443",
        ],
        vec!["configure-tunnel", "--dcr-refresh-policy", "remember"],
        vec!["status", "--dcr-refresh-policy", "reusable"],
        vec!["status", "--funnel-port", "443"],
    ] {
        assert!(input(&args).is_err(), "{args:?}");
    }
}

fn private_fixture_file(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for parent in path.ancestors().skip(1).take_while(|path| {
            path.starts_with(std::env::temp_dir()) && *path != std::env::temp_dir()
        }) {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn fake_tailscale_ready_443() -> (tempfile::TempDir, PathBuf) {
    const SOURCE: &str = r##"
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first().map(String::as_str);
    if first == Some("version") {
        print!("1.70.0\n");
    } else if first == Some("status") {
        print!("{}", r#"{"BackendState":"Running","Self":{"Online":true,"DNSName":"node.tailnet.ts.net.","Capabilities":{"funnel":true}},"CertDomains":["node.tailnet.ts.net"]}"#);
    } else {
        print!("{{}}");
    }
}
"##;
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("tailscale-fixture.rs");
    let binary = directory
        .path()
        .join(format!("tailscale-fake{}", std::env::consts::EXE_SUFFIX));
    std::fs::write(&source, SOURCE).unwrap();
    let status =
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("--edition=2021")
            .arg("-O")
            .arg(&source)
            .arg("-o")
            .arg(&binary)
            .status()
            .unwrap();
    assert!(status.success());
    (directory, binary)
}

#[tokio::test]
async fn tailscale_preflight_projection_and_configure_tunnel_persist_reusable_dcr_policy() {
    let (fake_dir, binary) = fake_tailscale_ready_443();
    let _ = fake_dir;
    let previous = std::env::var_os("WEBCODEX_TAILSCALE_BIN");
    std::env::set_var("WEBCODEX_TAILSCALE_BIN", &binary);

    let projected = super::super::run(&["tailscale-preflight".to_owned(), "--json".to_owned()])
        .await
        .unwrap();
    let preflight: Value = serde_json::from_str(&projected).unwrap();
    assert_eq!(preflight["installed"], true);
    assert_eq!(preflight["running"], true);
    assert_eq!(preflight["online"], true);
    assert_eq!(preflight["ready"], true);
    assert_eq!(preflight["dns_name"], "node.tailnet.ts.net");
    assert_eq!(preflight["https_cert_ready"], true);
    assert_eq!(preflight["funnel_capability"], true);
    assert_eq!(preflight["recommended_port"], 443);
    assert_eq!(
        preflight["recommended_origin"],
        "https://node.tailnet.ts.net"
    );
    assert_eq!(preflight["occupied_ports"], json!([]));
    assert_eq!(preflight["allowed_ports"], json!([443, 8443, 10000]));

    let directory = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let physical = directory.path().canonicalize().unwrap();
    #[cfg(not(unix))]
    let physical = directory.path().to_path_buf();
    let root = physical.join("environment");
    let store = EnvironmentStore::open(root.clone()).unwrap();
    let environment = json!({
        "schema_version": 1,
        "environment_id": "fixture",
        "username": "authenticated-owner",
        "runner_client_id": "runner",
        "projects": [],
        "configured": true,
        "request": {
            "service_scope": "system",
            "mode": {"kind": "create", "listen": "127.0.0.1:8888"},
            "server_url": "http://127.0.0.1:8888",
            "project": null,
            "runner": false,
            "runner_display_name": null,
            "account": {"name": "owner", "identity": "1000", "home": physical},
            "binaries": {
                "cli": physical.join("webcodex"),
                "server": physical.join("webcodex-server"),
                "runner": physical.join("webcodex-runner")
            }
        }
    });
    store
        .save_environment(&serde_json::from_value(environment).unwrap())
        .unwrap();
    private_fixture_file(
        &root.join("server/webcodex.env"),
        b"WEBCODEX_ADDR=127.0.0.1:8888\nWEBCODEX_TOKEN=private-bootstrap\n",
    );
    private_fixture_file(
        &root.join("server/cloudflare-ingress.json"),
        br#"{"port":8889}"#,
    );

    let input = input(&[
        "configure-tunnel",
        "tailscale_demo",
        "--provider",
        "tailscale_funnel",
        "--dcr-refresh-policy",
        "reusable",
        "--oauth-dcr",
        "true",
        "--host",
        "embedded",
        "--json",
    ])
    .unwrap();
    let backend = NativeEnvironment::new().unwrap();
    let output = configure(&store, &backend, &input).await.unwrap();
    let configured: Value = serde_json::from_str(&output).unwrap();
    assert_eq!(
        configured["profile"]["provider"]["kind"],
        "tailscale_funnel"
    );
    assert_eq!(
        configured["profile"]["provider"]["public_origin"],
        "https://node.tailnet.ts.net"
    );
    assert_eq!(configured["profile"]["provider"]["funnel_port"], 443);
    assert_eq!(
        configured["profile"]["dcr_refresh_token_policy"],
        "reusable"
    );
    assert_eq!(
        configured["profile"]["oauth_dynamic_registration_enabled"],
        true
    );

    let binding =
        std::fs::read_to_string(root.join("server/tunnels/tailscale_demo/webcodex.env")).unwrap();
    assert!(binding.contains("WEBCODEX_TUNNEL_PROVIDER=tailscale_funnel"));
    assert!(!binding.contains("CLOUDFLARE_TUNNEL_TOKEN_REF"));
    assert!(!binding.contains("TOKEN"));

    match previous {
        Some(value) => std::env::set_var("WEBCODEX_TAILSCALE_BIN", value),
        None => std::env::remove_var("WEBCODEX_TAILSCALE_BIN"),
    }
}
