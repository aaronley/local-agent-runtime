//! Phase 2 Wave 2 focused security tests: egress proxy, polling redirect
//! rejection, universal ambient secret env scrubbing, lease binding and
//! revocation, config validation, and the cross-crate spawn source audit.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use webcodex_core::egress_policy::{EgressHostRule, EgressMode, EgressPolicy};
use webcodex_core::security_plane::{
    compute_secret_lease_binding_digest, OpaqueSecretLeaseRef, SecretLeaseStatus,
    SecretLeaseTargetKind,
};

use super::config::{
    default_websocket_connect_timeout_secs, validate_sandbox_and_egress, EgressConfig,
    InstructionsConfig, RunnerConfig, RunnerPolicy, SandboxConfig, ShellConfig, SkillsConfig,
    SshConfig,
};
use super::egress_proxy::EgressProxy;
use super::secret_leases::SecretLeaseManager;

fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct EnvRestore(Vec<(&'static str, Option<std::ffi::OsString>)>);

impl EnvRestore {
    fn set(&mut self, key: &'static str, value: &str) {
        self.0.push((key, std::env::var_os(key)));
        std::env::set_var(key, value);
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (key, value) in self.0.drain(..).rev() {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

struct Wave2TempDir {
    path: PathBuf,
}

impl Wave2TempDir {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Wave2TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn wave2_tempdir() -> Wave2TempDir {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("wave2-tmp");
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let path = base.join(format!("wave2-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&path)
        .unwrap_or_else(|error| panic!("create wave2 temp dir {}: {error}", path.display()));
    Wave2TempDir { path }
}

fn wave2_runner_config(policy: RunnerPolicy, project_registry_dir: PathBuf) -> RunnerConfig {
    RunnerConfig {
        server_url: "http://127.0.0.1:8000".to_string(),
        server_url_override: None,
        token: "test-token".to_string(),
        client_id: "oe".to_string(),
        display_name: None,
        owner: Some("alice".to_string()),
        hostname: None,
        host_context: None,
        project_registry_dir: Some(project_registry_dir),
        poll_interval_ms: 1000,
        capabilities: None,
        max_concurrent_jobs: None,
        policy,
        shell: ShellConfig::default(),
        skills: SkillsConfig::default(),
        instructions: InstructionsConfig::default(),
        ssh: SshConfig::default(),
        transport: None,
        websocket_connect_timeout_secs: default_websocket_connect_timeout_secs(),
        quic: None,
        tool_providers: Default::default(),
        mcp_gateway: Default::default(),
        plugins: Default::default(),
        acp: Default::default(),
    }
}

fn wave2_sink() -> (
    super::RunnerSink,
    tokio::sync::mpsc::Receiver<webcodex_core::runner_protocol::RunnerEnvelope>,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    (
        super::RunnerSink::WebSocket {
            tx,
            client_id: "ws-client".to_string(),
            runner_instance_id: "ws-inst".to_string(),
        },
        rx,
    )
}

fn wave2_request(
    kind: &str,
    cwd: &Path,
    command: &str,
) -> webcodex_core::runner_protocol::RunnerRequest {
    webcodex_core::runner_protocol::RunnerRequest {
        computer_control_epoch: None,
        login: false,
        shell: None,
        request_id: format!("req-{kind}"),
        client_id: "ws-client".to_string(),
        kind: kind.to_string(),
        job_id: None,
        cwd: Some(cwd.to_string_lossy().to_string()),
        path: None,
        content: None,
        max_bytes: None,
        expected_sha256: None,
        expected_prefix: None,
        start_line: None,
        end_line: None,
        create_dirs: false,
        command: command.to_string(),
        process: None,
        script: None,
        stdin: None,
        timeout_secs: 30,
        requested_by: "tester".to_string(),
        created_at: 0,
        validation: None,
        lsp: None,
        job_context: None,
        mcp_gateway: None,
        plugin_gateway: None,
        coding_agent: None,
        persistent_shell: None,
        security_context: None,
    }
}

// ---------------------------------------------------------------------------
// Config defaults and validation
// ---------------------------------------------------------------------------

#[test]
fn wave2_config_legacy_runner_policy_defaults() {
    let policy: RunnerPolicy = toml::from_str("").expect("legacy policy parses");
    assert_eq!(
        policy.sandbox.mode,
        webcodex_core::security_plane::SandboxMode::ResourceLimitsOnly
    );
    assert!(!policy.sandbox.require_os_sandbox);
    assert_eq!(policy.sandbox.max_processes, 64);
    assert!(policy.sandbox.restrict_ui);
    assert_eq!(policy.sandbox.max_memory_mb, 4096);
    assert_eq!(policy.egress.mode, EgressMode::DenyAll);
}

#[test]
fn wave2_sandbox_config_validation_fail_closed() {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    if let Some(home) = home {
        let mut policy = RunnerPolicy::default();
        policy.sandbox.readonly_roots = vec![home];
        let error = validate_sandbox_and_egress(&policy).expect_err("home root rejected");
        assert!(
            error.contains("profile") || error.contains("home"),
            "{error}"
        );
    }
    let mut policy = RunnerPolicy::default();
    policy.sandbox.readonly_roots = vec![PathBuf::from(r"C:\Users\someone\.ssh")];
    let error = validate_sandbox_and_egress(&policy).expect_err(".ssh rejected");
    assert!(error.contains("credential"), "{error}");

    let mut policy = RunnerPolicy::default();
    policy.sandbox.mode = webcodex_core::security_plane::SandboxMode::OsSandbox;
    policy.egress = EgressConfig {
        mode: EgressMode::Allowlist,
        require_kernel_egress_enforcement: true,
        ..EgressConfig::default()
    };
    let error =
        validate_sandbox_and_egress(&policy).expect_err("kernel allowlist must fail closed");
    assert!(
        error.contains("kernel_egress_allowlist_unsupported_unprivileged"),
        "{error}"
    );

    policy.egress = EgressConfig {
        mode: EgressMode::DenyAll,
        require_kernel_egress_enforcement: true,
        ..EgressConfig::default()
    };
    validate_sandbox_and_egress(&policy).expect("OsSandbox + DenyAll kernel enforced");

    let mut policy = RunnerPolicy::default();
    policy.sandbox.mode = webcodex_core::security_plane::SandboxMode::OsSandbox;
    policy.sandbox.require_os_sandbox = false;
    policy.egress = EgressConfig::default();
    validate_sandbox_and_egress(&policy).expect("OsSandbox + DenyAll without kernel requirement");
    assert_eq!(
        policy.sandbox.max_processes,
        SandboxConfig::default().max_processes
    );

    // OsSandbox + Allowlist/PublicOnly must fail closed even when the operator
    // did NOT request kernel egress enforcement.
    for mode in [EgressMode::Allowlist, EgressMode::PublicOnly] {
        let mut policy = RunnerPolicy::default();
        policy.sandbox.mode = webcodex_core::security_plane::SandboxMode::OsSandbox;
        policy.egress = EgressConfig {
            mode,
            allowed_hosts: vec!["allowed.example".to_string()],
            require_kernel_egress_enforcement: false,
            ..EgressConfig::default()
        };
        let error = validate_sandbox_and_egress(&policy)
            .expect_err("OsSandbox + allowlist/public-only must fail closed");
        assert!(
            error.contains("kernel_egress_allowlist_unsupported_unprivileged"),
            "{error}"
        );
    }

    // AppContainer grants network capabilities all-or-nothing: only
    // Unrestricted may set allow_network.
    let mut policy = RunnerPolicy::default();
    policy.egress.mode = EgressMode::DenyAll;
    assert!(
        !policy
            .spawn_options(None, Vec::new())
            .sandbox
            .expect("sandbox spec")
            .allow_network
    );
    policy.egress.mode = EgressMode::Allowlist;
    assert!(
        !policy
            .spawn_options(None, Vec::new())
            .sandbox
            .expect("sandbox spec")
            .allow_network
    );
    policy.egress.mode = EgressMode::Unrestricted;
    assert!(
        policy
            .spawn_options(None, Vec::new())
            .sandbox
            .expect("sandbox spec")
            .allow_network
    );
}

// ---------------------------------------------------------------------------
// Egress proxy
// ---------------------------------------------------------------------------

fn start_echo_server() -> (String, u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4];
            if stream.read_exact(&mut buf).is_ok() {
                let _ = stream.write_all(b"PONG");
            }
        }
    });
    ("127.0.0.1".to_string(), port, handle)
}

fn connect_and_read(proxy: &EgressProxy, request: &str) -> String {
    let mut client = TcpStream::connect(proxy.address()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(read) => {
                response.extend_from_slice(&buf[..read]);
                if response.windows(4).any(|w| w == b"\r\n\r\n") && !request.starts_with("CONNECT")
                {
                    break;
                }
                if response.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&response).into_owned()
}

#[test]
fn wave2_egress_proxy_authenticates_pins_and_blocks() {
    let (host, target_port, echo_thread) = start_echo_server();
    let policy = EgressPolicy {
        mode: EgressMode::Allowlist,
        allowed_hosts: vec![EgressHostRule::new(host.clone(), vec![target_port])],
        allow_loopback: true,
        allow_private_ips: false,
        enforce_https_only: false,
        require_kernel_egress_enforcement: false,
    };
    let proxy = EgressProxy::start(policy).unwrap();
    assert_eq!(
        proxy.enforcement_level(),
        webcodex_core::egress_policy::EgressEnforcementLevel::ProxyMediatedAdvisory
    );
    let auth = proxy.authorization_header();

    // Missing credentials -> 407.
    let response = connect_and_read(
        &proxy,
        &format!("CONNECT {host}:{target_port} HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert!(response.starts_with("HTTP/1.1 407"), "{response}");

    // Authorized CONNECT to the allowlisted loopback target succeeds and tunnels.
    let mut client = TcpStream::connect(proxy.address()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!(
        "CONNECT {host}:{target_port} HTTP/1.1\r\nHost: {host}:{target_port}\r\nProxy-Authorization: {auth}\r\n\r\n"
    );
    client.write_all(request.as_bytes()).unwrap();
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    while !header.windows(4).any(|w| w == b"\r\n\r\n") {
        client.read_exact(&mut byte).unwrap();
        header.push(byte[0]);
    }
    let header_text = String::from_utf8_lossy(&header);
    assert!(header_text.starts_with("HTTP/1.1 200"), "{header_text}");
    client.write_all(b"PING").unwrap();
    let mut pong = [0u8; 4];
    client.read_exact(&mut pong).unwrap();
    assert_eq!(&pong, b"PONG");
    drop(client);
    echo_thread.join().unwrap();

    // Cloud metadata is blocked even if listed as an allowed host.
    let metadata = connect_and_read(
        &proxy,
        &format!(
            "CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254\r\nProxy-Authorization: {auth}\r\n\r\n"
        ),
    );
    assert!(metadata.starts_with("HTTP/1.1 403"), "{metadata}");

    // Unlisted host is blocked with 403.
    let unlisted = connect_and_read(
        &proxy,
        &format!(
            "CONNECT unlisted.example:443 HTTP/1.1\r\nHost: unlisted.example\r\nProxy-Authorization: {auth}\r\n\r\n"
        ),
    );
    assert!(unlisted.starts_with("HTTP/1.1 403"), "{unlisted}");
}

// ---------------------------------------------------------------------------
// Polling redirect rejection
// ---------------------------------------------------------------------------

#[test]
fn wave2_polling_client_rejects_redirect_without_forwarding_token() {
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    target_listener.set_nonblocking(true).unwrap();
    let target_port = target_listener.local_addr().unwrap().port();

    let source_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let source_port = source_listener.local_addr().unwrap().port();
    let (auth_tx, auth_rx) = mpsc::channel::<String>();
    let stop = Arc::new(AtomicBool::new(false));
    let source_stop = Arc::clone(&stop);
    let source_thread = std::thread::spawn(move || {
        while !source_stop.load(Ordering::Acquire) {
            match source_listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut data = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !data.windows(4).any(|w| w == b"\r\n\r\n") {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(read) => data.extend_from_slice(&buf[..read]),
                        }
                    }
                    let text = String::from_utf8_lossy(&data);
                    let auth = text
                        .lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            if key.trim().eq_ignore_ascii_case("authorization") {
                                value.trim().strip_prefix("Bearer ").map(str::to_string)
                            } else {
                                None
                            }
                        })
                        .unwrap_or_default();
                    let _ = auth_tx.send(auth);
                    let response = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(response.as_bytes());
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let client = super::transport::polling::build_polling_http_client().unwrap();
    let response = client
        .get(format!("http://127.0.0.1:{source_port}/poll"))
        .bearer_auth("wc_runner_secret_bearer_token")
        .send()
        .expect("poll request");
    assert_eq!(
        response.status().as_u16(),
        302,
        "redirect must not be followed"
    );
    stop.store(true, Ordering::Release);
    let auth = auth_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(auth, "wc_runner_secret_bearer_token");
    source_thread.join().unwrap();
    // The redirect target must never receive the request or bearer token.
    let target_accept = target_listener.accept();
    assert!(
        target_accept.is_err(),
        "redirect target must not receive a forwarded request"
    );
}

// ---------------------------------------------------------------------------
// Universal ambient secret env scrubbing
// ---------------------------------------------------------------------------

#[test]
fn wave2_ambient_secret_env_scrubbing_inherit_isolated_and_profile() {
    use super::config::{ShellConfig, ShellEnvironmentMode, ShellProfileConfig};
    use super::shell::{
        base_shell_env, is_ambient_secret_env_key, is_sensitive_env_key, parse_env_payload,
        remove_sensitive_env,
    };
    let _guard = env_lock();
    let mut restore = EnvRestore(Vec::new());
    restore.set("OPENAI_API_KEY", "sk-sentinel-openai");
    restore.set("ANTHROPIC_API_KEY", "sk-ant-sentinel");
    restore.set("GEMINI_API_KEY", "gemini-sentinel");
    restore.set("GITHUB_TOKEN", "ghp_sentinel");
    restore.set("AWS_SECRET_ACCESS_KEY", "aws-sentinel");
    restore.set("AWS_ACCESS_KEY_ID", "AKIA_SENTINEL");
    restore.set("SSH_AUTH_SOCK", "/tmp/sentinel-agent.sock");
    restore.set("WEBCODEX_TOKEN", "wc-sentinel-token");
    restore.set("DESKTOP_MCP_ENV_TEST", "1");
    restore.set("CUSTOM_API_KEY", "custom-allowlisted-value");

    for key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "SSH_AUTH_SOCK",
        "CUSTOM_API_KEY",
        "MY_PASSWORD",
        "DEPLOY_SECRET_KEY",
        "SERVICE_ACCESS_TOKEN",
        "TLS_PRIVATE_KEY",
    ] {
        assert!(
            is_ambient_secret_env_key(key),
            "{key} must be ambient secret"
        );
    }
    assert!(!is_ambient_secret_env_key("PATH"));
    assert!(is_sensitive_env_key("WEBCODEX_TOKEN"));
    assert!(is_sensitive_env_key("Authorization"));

    // Inherit mode strips ambient secrets and WebCodex sensitive keys; an
    // allowlisted ambient key inherits, but sensitive/desktop keys never can
    // be allowlisted.
    let shell = ShellConfig {
        environment_mode: ShellEnvironmentMode::Inherit,
        inherit_env_allowlist: vec![
            "CUSTOM_API_KEY".to_string(),
            "WEBCODEX_TOKEN".to_string(),
            "DESKTOP_MCP_ENV_TEST".to_string(),
        ],
        ..ShellConfig::default()
    };
    let env = base_shell_env(&shell, &ShellProfileConfig::default()).unwrap();
    for key in [
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "SSH_AUTH_SOCK",
        "WEBCODEX_TOKEN",
        "DESKTOP_MCP_ENV_TEST",
    ] {
        assert!(!env.contains_key(key), "{key} must not be inherited");
    }
    assert_eq!(
        env.get("CUSTOM_API_KEY").map(String::as_str),
        Some("custom-allowlisted-value")
    );

    // Isolated mode contains none of the ambient secrets.
    let isolated = ShellConfig {
        environment_mode: ShellEnvironmentMode::Isolated,
        ..ShellConfig::default()
    };
    let env = base_shell_env(&isolated, &ShellProfileConfig::default()).unwrap();
    for key in [
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "WEBCODEX_TOKEN",
        "DESKTOP_MCP_ENV_TEST",
    ] {
        assert!(!env.contains_key(key), "{key} must not be in isolated env");
    }

    // Profile init-script env payload filters ambient/sensitive keys.
    let payload = b"PATH=/usr/bin\0OPENAI_API_KEY=sk\nGITHUB_TOKEN=ghp\nAWS_SECRET_ACCESS_KEY=aws\nWEBCODEX_TOKEN=wc\0DESKTOP_MCP_ENV_X=1\0";
    let parsed = parse_env_payload(payload, "test").unwrap();
    assert!(parsed.contains_key("PATH"));
    for key in [
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "WEBCODEX_TOKEN",
        "DESKTOP_MCP_ENV_X",
    ] {
        assert!(!parsed.contains_key(key), "profile payload leaked {key}");
    }

    let mut snapshot = std::collections::HashMap::from([
        ("OPENAI_API_KEY".to_string(), "x".to_string()),
        ("PATH".to_string(), "/bin".to_string()),
    ]);
    remove_sensitive_env(&mut snapshot);
    assert!(!snapshot.contains_key("OPENAI_API_KEY"));
    assert!(snapshot.contains_key("PATH"));
}

// ---------------------------------------------------------------------------
// Secret lease binding / expiry / revocation
// ---------------------------------------------------------------------------

#[test]
fn wave2_secret_lease_binding_expiry_revocation_and_resolution() {
    let _guard = env_lock();
    let mut restore = EnvRestore(Vec::new());
    restore.set("WEBCODEX_TEST_LEASE_SECRET", "lease-secret-value");

    let now = super::secret_leases::now_unix_secs();
    let make_lease = |lease_id: &str,
                      secret_ref: &str,
                      kind: SecretLeaseTargetKind,
                      target_id: &str,
                      expires_at: i64|
     -> OpaqueSecretLeaseRef {
        let project = Some("project-1");
        OpaqueSecretLeaseRef {
            lease_id: lease_id.to_string(),
            secret_ref: secret_ref.to_string(),
            target_kind: kind,
            target_id: target_id.to_string(),
            project: project.map(str::to_string),
            expires_at,
            binding_digest: compute_secret_lease_binding_digest(
                secret_ref, &kind, target_id, project,
            ),
        }
    };

    let manager = SecretLeaseManager::new(None);
    let lease = make_lease(
        "wc_lease_test123456",
        "env:WEBCODEX_TEST_LEASE_SECRET",
        SecretLeaseTargetKind::McpProvider,
        "provider-1",
        now + 600,
    );
    let resolved = manager
        .resolve_leased_secret(
            &lease,
            SecretLeaseTargetKind::McpProvider,
            "provider-1",
            now,
        )
        .expect("valid lease resolves");
    assert_eq!(resolved.value, "lease-secret-value");
    assert_eq!(resolved.lease_id, lease.lease_id);
    let debug = format!("{resolved:?}");
    assert!(
        !debug.contains("lease-secret-value"),
        "debug must redact value"
    );

    // Cross-target binding mismatch.
    assert_eq!(
        manager
            .resolve_leased_secret(
                &lease,
                SecretLeaseTargetKind::McpProvider,
                "provider-2",
                now
            )
            .err(),
        Some("lease_binding_mismatch")
    );
    assert_eq!(
        manager
            .resolve_leased_secret(
                &lease,
                SecretLeaseTargetKind::NativePlugin,
                "provider-1",
                now
            )
            .err(),
        Some("lease_binding_mismatch")
    );
    let mut tampered = lease.clone();
    tampered.binding_digest = "0".repeat(64);
    assert_eq!(
        manager
            .resolve_leased_secret(
                &tampered,
                SecretLeaseTargetKind::McpProvider,
                "provider-1",
                now
            )
            .err(),
        Some("lease_binding_mismatch")
    );

    // Expired lease.
    let expired = make_lease(
        "wc_lease_expired12345",
        "env:WEBCODEX_TEST_LEASE_SECRET",
        SecretLeaseTargetKind::McpProvider,
        "provider-1",
        now - 1,
    );
    assert_eq!(
        manager
            .resolve_leased_secret(
                &expired,
                SecretLeaseTargetKind::McpProvider,
                "provider-1",
                now
            )
            .err(),
        Some("lease_expired")
    );

    // Revocation wins and returns the acknowledgement.
    let request = webcodex_core::runner_protocol::RevokeSecretLeaseRequest {
        lease_id: lease.lease_id.clone(),
        target_kind: SecretLeaseTargetKind::McpProvider,
        target_id: "provider-1".to_string(),
    };
    let ack = manager.record_revocation(&request);
    assert_eq!(ack.lease_id, lease.lease_id);
    assert_eq!(ack.status, SecretLeaseStatus::Revoked);
    assert!(manager.is_revoked(&lease.lease_id));
    assert_eq!(
        manager
            .resolve_leased_secret(
                &lease,
                SecretLeaseTargetKind::McpProvider,
                "provider-1",
                now
            )
            .err(),
        Some("lease_revoked")
    );

    // Runner credentials and ambient cloud secrets can never be resolved from
    // the Runner process environment through env:<VAR>.
    let sensitive_env = make_lease(
        "wc_lease_sensitiv123",
        "env:WEBCODEX_TOKEN",
        SecretLeaseTargetKind::McpProvider,
        "provider-1",
        now + 600,
    );
    assert_eq!(
        manager
            .resolve_leased_secret(
                &sensitive_env,
                SecretLeaseTargetKind::McpProvider,
                "provider-1",
                now
            )
            .err(),
        Some("secret_ref_unavailable_on_runner")
    );
    let ambient_env = make_lease(
        "wc_lease_ambient1234",
        "env:OPENAI_API_KEY",
        SecretLeaseTargetKind::McpProvider,
        "provider-1",
        now + 600,
    );
    assert_eq!(
        manager
            .resolve_leased_secret(
                &ambient_env,
                SecretLeaseTargetKind::McpProvider,
                "provider-1",
                now
            )
            .err(),
        Some("secret_ref_unavailable_on_runner")
    );

    // Missing local vault secret ref fails closed without touching the wire.
    let missing = make_lease(
        "wc_lease_missing1234",
        "vault://missing-secret",
        SecretLeaseTargetKind::AcpAgent,
        "agent-1",
        now + 600,
    );
    assert_eq!(
        manager
            .resolve_leased_secret(&missing, SecretLeaseTargetKind::AcpAgent, "agent-1", now)
            .err(),
        Some("secret_ref_unavailable_on_runner")
    );
}

// ---------------------------------------------------------------------------
// mcp_gateway_http shared egress policy + allowlist
// ---------------------------------------------------------------------------

#[test]
fn wave2_mcp_gateway_http_uses_shared_ip_policy_and_allowlist() {
    use super::mcp_gateway_http::{ip_is_public, resolve_and_pin_endpoint_with_allowlist};
    assert!(!ip_is_public("169.254.169.254".parse().unwrap()));
    assert!(!ip_is_public("127.0.0.1".parse().unwrap()));
    assert!(!ip_is_public("10.0.0.1".parse().unwrap()));
    assert!(ip_is_public("1.1.1.1".parse().unwrap()));

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let blocked = runtime.block_on(resolve_and_pin_endpoint_with_allowlist(
        "https://unlisted.example/mcp",
        Duration::from_secs(1),
        Some(&["allowed.example".to_string()]),
    ));
    assert!(matches!(blocked, Err("provider_endpoint_blocked")));
}

// ---------------------------------------------------------------------------
// Pass 1 integrated security regressions
// ---------------------------------------------------------------------------

#[cfg(windows)]
#[test]
fn wave2_pass1_parent_junction_rejected_before_acl_grant() {
    use std::process::Command;
    use webcodex_process::{ManagedChild, ProcessSandboxMode, ProcessSandboxSpec, SpawnOptions};
    let tmp = wave2_tempdir();
    let target = tmp.path().join("target");
    let child = target.join("child");
    let junction = tmp.path().join("junction");
    let journal = tmp.path().join("journal");
    std::fs::create_dir_all(&child).unwrap();
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            junction.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("mklink /J");
    assert!(status.success(), "junction setup failed");
    let mut command = Command::new("cmd.exe");
    command.args(["/C", "exit", "0"]);
    let options = SpawnOptions {
        windows_creation_flags: 0,
        windows_silent_child_breakaway: false,
        resource_limits: Some(webcodex_process::ProcessResourceLimits::default()),
        sandbox: Some(ProcessSandboxSpec {
            mode: ProcessSandboxMode::OsSandbox,
            require_os_sandbox: true,
            writable_roots: vec![junction.join("child")],
            readonly_roots: Vec::new(),
            allow_network: false,
            journal_dir: Some(journal.clone()),
            protect_git_metadata: false,
            source_git_dir: None,
            git_protection_error: None,
        }),
    };
    let error = match ManagedChild::spawn_with_policy(&mut command, options) {
        Ok(_) => panic!("parent junction must be rejected before ACL grant"),
        Err(error) => error,
    };
    let message = error.to_string();
    assert!(
        message.contains("reparse_point_rejected"),
        "expected reparse rejection, got {message}"
    );
    assert!(
        !journal.exists()
            || std::fs::read_dir(&journal)
                .map(|mut d| d.next().is_none())
                .unwrap_or(true),
        "no journal may be created for rejected ancestor junction"
    );
}

#[test]
fn wave2_pass1_validation_git_and_ssh_children_do_not_inherit_secrets() {
    let _guard = env_lock();
    let mut restore = EnvRestore(Vec::new());
    restore.set("WEBCODEX_TOKEN", "wc-sentinel-token");
    restore.set("OPENAI_API_KEY", "sk-sentinel-openai");
    restore.set("AWS_BEARER_TOKEN_BEDROCK", "aws-bedrock-sentinel");
    restore.set("SSH_AUTH_SOCK", "/tmp/sentinel-agent.sock");
    let tmp = wave2_tempdir();

    // Validation child (run_bounded) scrubs before spawn.
    let cmd_exe = if cfg!(windows) { "cmd.exe" } else { "sh" };
    let args: Vec<String> = if cfg!(windows) {
        vec!["/C".to_string(), "set".to_string()]
    } else {
        vec!["-c".to_string(), "env".to_string()]
    };
    let captured = super::validation::run_bounded(Path::new(cmd_exe), &args, tmp.path(), 10, None);
    let stdout = String::from_utf8_lossy(&captured.stdout);
    for secret in [
        "wc-sentinel-token",
        "sk-sentinel-openai",
        "aws-bedrock-sentinel",
    ] {
        assert!(
            !stdout.contains(secret),
            "validation child leaked {secret}: {stdout}"
        );
    }

    // Git child (run_git_bounded_with_program) scrubs before spawn.
    let git_args: Vec<&str> = if cfg!(windows) {
        vec!["/C", "set"]
    } else {
        vec!["-c", "env"]
    };
    let git = super::projects::run_git_bounded_with_program(
        cmd_exe,
        tmp.path(),
        &git_args,
        std::time::Duration::from_secs(10),
        None,
    )
    .expect("run git-bounded fixture");
    let git_stdout = String::from_utf8_lossy(&git.stdout);
    for secret in [
        "wc-sentinel-token",
        "sk-sentinel-openai",
        "aws-bedrock-sentinel",
    ] {
        assert!(
            !git_stdout.contains(secret),
            "git child leaked {secret}: {git_stdout}"
        );
    }

    // SSH child command scrubs ambient/WebCodex secrets while explicitly
    // preserving SSH_AUTH_SOCK for the agent transport.
    let ssh = super::ssh::ssh_command_with_config(None);
    let removed: Vec<String> = ssh
        .get_envs()
        .filter_map(|(key, value)| {
            value
                .is_none()
                .then(|| key.to_string_lossy().to_ascii_uppercase())
        })
        .collect();
    for key in [
        "WEBCODEX_TOKEN",
        "OPENAI_API_KEY",
        "AWS_BEARER_TOKEN_BEDROCK",
    ] {
        assert!(
            removed.iter().any(|removed_key| removed_key == key),
            "ssh command must explicitly remove {key}"
        );
    }
    assert!(
        !removed
            .iter()
            .any(|removed_key| removed_key == "SSH_AUTH_SOCK"),
        "ssh command must preserve SSH_AUTH_SOCK"
    );
}

#[test]
fn wave2_pass1_detached_job_fails_closed_when_os_sandbox_required() {
    let tmp = wave2_tempdir();
    let mut policy = RunnerPolicy::default();
    policy.allow_cwd_anywhere = true;
    policy.sandbox.mode = webcodex_core::security_plane::SandboxMode::OsSandbox;
    policy.sandbox.require_os_sandbox = true;
    let cfg = wave2_runner_config(policy, tmp.path().join("registry"));
    let pdir = super::config::project_registry_dir(&cfg).unwrap();
    let runtime = Arc::new(super::config::ReloadableRunnerConfig::new(
        cfg.clone(),
        tmp.path().join("runner.toml"),
    ));
    let hot = runtime.snapshot();
    let jobs = super::job_manager::JobManager::new(1);
    let shells =
        super::PersistentShellManager::new(&cfg.shell, super::SshConnectionPool::default());
    let (sink, mut rx) = wave2_sink();
    let mut request = wave2_request("start_detached_process_job", tmp.path(), "");
    request.job_id = Some("job-detached-sandbox".to_string());
    request.process = Some(webcodex_core::runner_protocol::ShellProcessArgv {
        executable: "never-started".to_string(),
        args: Vec::new(),
    });
    let cwd_text = tmp.path().to_string_lossy().to_string();
    request.job_context = Some(webcodex_core::runner_protocol::ShellJobContext {
        runtime_project_id: Some("agent:runner:demo".to_string()),
        workflow_session_id: None,
        ssh_resource: None,
        project_cwd: Some(cwd_text.clone()),
        cwd: Some(cwd_text),
        purpose: Some("test".to_string()),
        shell: Some("direct_argv".to_string()),
        command_preview: "never-started".to_string(),
        validation_steps: Vec::new(),
        validation: None,
        structured_execution: Some(
            webcodex_core::runner_protocol::ShellJobStructuredExecutionMetadata {
                execution_source: "run_detached_process".to_string(),
                language: None,
                script_bytes: None,
                arg_count: 0,
                stdin_present: false,
                validation_identity: None,
                validation_tool: None,
                assertion_name: None,
            },
        ),
    });
    let handled = super::dispatch::dispatch_request(
        &sink,
        &hot,
        &runtime,
        &jobs,
        &shells,
        &pdir,
        &super::LspSupervisor::default(),
        request,
    )
    .unwrap();
    assert!(handled);
    let mut found_rejection = false;
    let mut seen = Vec::new();
    while let Ok(envelope) = rx.try_recv() {
        let encoded = serde_json::to_string(&envelope).expect("serialize envelope");
        if encoded.contains("detached_os_sandbox_unsupported") {
            found_rejection = true;
            break;
        }
        seen.push(encoded);
    }
    assert!(
        found_rejection,
        "expected detached_os_sandbox_unsupported in job/result envelope; seen={seen:?}"
    );
}

#[test]
fn wave2_pass1_production_mcp_gateway_rejects_deny_all_and_unlisted_non_443() {
    use super::config::{ActivePolicyGuard, McpGatewayConfig, McpGatewayProviderConfig};
    use super::mcp_gateway::McpGatewayManager;
    use webcodex_core::mcp_gateway::{
        McpGatewayRequest, McpGatewayResponsePayload, McpGatewayTransportKind,
    };

    fn provider(url: &str) -> McpGatewayProviderConfig {
        McpGatewayProviderConfig {
            id: "prov-http".to_string(),
            name: "Provider HTTP".to_string(),
            transport: McpGatewayTransportKind::StreamableHttp,
            executable: String::new(),
            args: Vec::new(),
            cwd: None,
            env_from_env: Default::default(),
            url: Some(url.to_string()),
            bearer_token_env: None,
            headers_from_env: Default::default(),
            timeout_secs: Some(5),
        }
    }

    fn invoke(manager: &McpGatewayManager) -> Result<McpGatewayResponsePayload, String> {
        let provider = manager
            .provider_inventory()
            .into_iter()
            .next()
            .expect("provider");
        let response = manager.handle(McpGatewayRequest::ToolsList {
            provider_id: provider.provider_id,
            provider_instance_id: provider.provider_instance_id,
        });
        match (response.payload, response.error) {
            (Some(payload), None) => Ok(payload),
            (_, Some(error)) => Err(error.code),
            _ => Err("unexpected_response".to_string()),
        }
    }

    // DenyAll rejects Streamable HTTP before any DNS/connection attempt.
    let deny_all = RunnerPolicy::default();
    assert_eq!(deny_all.egress.mode, EgressMode::DenyAll);
    let guard = ActivePolicyGuard::new(deny_all);
    let manager = McpGatewayManager::new(&McpGatewayConfig {
        providers: vec![provider("https://blocked.example/mcp")],
        ..McpGatewayConfig::default()
    });
    assert_eq!(invoke(&manager).unwrap_err(), "provider_endpoint_blocked");
    drop(guard);

    // Allowlist rejects unlisted hosts and enforces the URL's actual port
    // (an allowlist rule without ports permits only 80/443, never 8443).
    let mut allow = RunnerPolicy::default();
    allow.egress = EgressConfig {
        mode: EgressMode::Allowlist,
        allowed_hosts: vec!["allowed.example".to_string()],
        ..EgressConfig::default()
    };
    let guard = ActivePolicyGuard::new(allow);
    let unlisted = McpGatewayManager::new(&McpGatewayConfig {
        providers: vec![provider("https://unlisted.example/mcp")],
        ..McpGatewayConfig::default()
    });
    assert_eq!(invoke(&unlisted).unwrap_err(), "provider_endpoint_blocked");
    let non_443 = McpGatewayManager::new(&McpGatewayConfig {
        providers: vec![provider("https://allowed.example:8443/mcp")],
        ..McpGatewayConfig::default()
    });
    assert_eq!(invoke(&non_443).unwrap_err(), "provider_endpoint_blocked");
    drop(guard);

    // Empty Allowlist fails closed (never treated as unrestricted).
    let mut empty_allow = RunnerPolicy::default();
    empty_allow.egress = EgressConfig {
        mode: EgressMode::Allowlist,
        allowed_hosts: Vec::new(),
        ..EgressConfig::default()
    };
    let guard = ActivePolicyGuard::new(empty_allow);
    let empty = McpGatewayManager::new(&McpGatewayConfig {
        providers: vec![provider("https://allowed.example/mcp")],
        ..McpGatewayConfig::default()
    });
    assert_eq!(invoke(&empty).unwrap_err(), "provider_endpoint_blocked");
    drop(guard);
}

#[test]
fn wave2_pass1_revoke_secret_lease_envelope_ack_and_subsequent_rejection() {
    let _guard = env_lock();
    let mut restore = EnvRestore(Vec::new());
    restore.set("WEBCODEX_TEST_LEASE_SECRET", "lease-secret-value");
    let tmp = wave2_tempdir();
    let mut policy = RunnerPolicy::default();
    policy.allow_cwd_anywhere = true;
    let cfg = wave2_runner_config(policy, tmp.path().join("registry"));
    let runtime = super::config::ReloadableRunnerConfig::new(cfg, tmp.path().join("runner.toml"));
    let now = super::secret_leases::now_unix_secs();
    let project = Some("project-1");
    let lease = OpaqueSecretLeaseRef {
        lease_id: "wc_lease_envelope1234".to_string(),
        secret_ref: "env:WEBCODEX_TEST_LEASE_SECRET".to_string(),
        target_kind: SecretLeaseTargetKind::McpProvider,
        target_id: "provider-1".to_string(),
        project: project.map(str::to_string),
        expires_at: now + 600,
        binding_digest: compute_secret_lease_binding_digest(
            "env:WEBCODEX_TEST_LEASE_SECRET",
            &SecretLeaseTargetKind::McpProvider,
            "provider-1",
            project,
        ),
    };
    runtime
        .secret_leases()
        .resolve_leased_secret(
            &lease,
            SecretLeaseTargetKind::McpProvider,
            "provider-1",
            now,
        )
        .expect("lease resolves before revocation");

    let request = webcodex_core::runner_protocol::RevokeSecretLeaseRequest {
        lease_id: lease.lease_id.clone(),
        target_kind: SecretLeaseTargetKind::McpProvider,
        target_id: "provider-1".to_string(),
    };
    let envelope = webcodex_core::runner_protocol::RunnerEnvelope::RevokeSecretLease { request };
    let response = super::transport::handle_control_envelope(&runtime, envelope)
        .expect("revoke envelope returns an ack");
    let ack = match response {
        webcodex_core::runner_protocol::RunnerEnvelope::RevokeSecretLeaseAck { ack } => ack,
        other => panic!("expected RevokeSecretLeaseAck, got {}", other.kind()),
    };
    assert_eq!(ack.lease_id, lease.lease_id);
    assert_eq!(ack.status, SecretLeaseStatus::Revoked);
    assert_eq!(
        runtime
            .secret_leases()
            .resolve_leased_secret(
                &lease,
                SecretLeaseTargetKind::McpProvider,
                "provider-1",
                now
            )
            .err(),
        Some("lease_revoked")
    );
}

#[test]
fn wave2_pass1_browser_domain_resolving_to_metadata_rejected_before_navigation() {
    let policy = EgressPolicy {
        mode: EgressMode::Allowlist,
        allowed_hosts: vec![EgressHostRule::new("rebind.example", Vec::new())],
        allow_loopback: false,
        allow_private_ips: false,
        enforce_https_only: true,
        require_kernel_egress_enforcement: false,
    };
    let metadata_resolver =
        |_host: &str, _port: u16| Ok(vec!["169.254.169.254".parse::<std::net::IpAddr>().unwrap()]);
    let error = webcodex_browser::resolve_and_validate_egress_url_with(
        &policy,
        "https://rebind.example/latest/meta-data",
        &metadata_resolver,
    )
    .expect_err("metadata-resolving domain must be rejected");
    assert_eq!(error.kind, "egress_denied");
    assert!(error.message.contains("CloudMetadata"), "{}", error.message);
}

#[cfg(windows)]
#[test]
fn wave2_pass1_non_appcontainer_shell_gets_egress_proxy_and_403_for_unlisted_host() {
    let tmp = wave2_tempdir();
    let mut policy = RunnerPolicy::default();
    policy.allow_cwd_anywhere = true;
    policy.sandbox.mode = webcodex_core::security_plane::SandboxMode::ResourceLimitsOnly;
    policy.egress = EgressConfig {
        mode: EgressMode::Allowlist,
        allowed_hosts: vec!["allowed.example".to_string()],
        enforce_https_only: true,
        ..EgressConfig::default()
    };
    let cfg = wave2_runner_config(policy, tmp.path().join("registry"));
    let pdir = super::config::project_registry_dir(&cfg).unwrap();
    let runtime = Arc::new(super::config::ReloadableRunnerConfig::new(
        cfg.clone(),
        tmp.path().join("runner.toml"),
    ));
    let hot = runtime.snapshot();
    let jobs = super::job_manager::JobManager::new(1);
    let shells =
        super::PersistentShellManager::new(&cfg.shell, super::SshConnectionPool::default());
    let (sink, mut rx) = wave2_sink();
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let powershell = Path::new(&system_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    assert!(powershell.is_file(), "powershell.exe must exist");
    let script = concat!(
        "$ErrorActionPreference='Continue'\r\n",
        "Write-Output ('PROXY=' + $env:HTTPS_PROXY)\r\n",
        "$out = & curl.exe -sS -v --max-time 8 https://unlisted.example/ 2>&1 | Out-String\r\n",
        "Write-Output ('CURL=' + ($out -replace \"`r?`n\", ' | '))\r\n"
    );
    let script_path = tmp.path().join("egress-probe.ps1");
    std::fs::write(&script_path, script).expect("write probe script");
    let mut request = wave2_request("run_process", tmp.path(), "");
    request.process = Some(webcodex_core::runner_protocol::ShellProcessArgv {
        executable: powershell.to_string_lossy().into_owned(),
        args: vec![
            "-NoProfile".to_string(),
            "-ExecutionPolicy".to_string(),
            "Bypass".to_string(),
            "-File".to_string(),
            script_path.to_string_lossy().into_owned(),
        ],
    });
    let handled = super::dispatch::dispatch_request(
        &sink,
        &hot,
        &runtime,
        &jobs,
        &shells,
        &pdir,
        &super::LspSupervisor::default(),
        request,
    )
    .unwrap();
    assert!(handled);
    let envelope = rx.try_recv().expect("run_process result envelope");
    let (stdout, stderr, error) = match envelope {
        webcodex_core::runner_protocol::RunnerEnvelope::Result { payload } => (
            payload.result.stdout.unwrap_or_default(),
            payload.result.stderr.unwrap_or_default(),
            payload.result.error,
        ),
        other => panic!("expected result envelope, got {}", other.kind()),
    };
    assert!(
        error.is_none(),
        "run_process failed: {error:?}; stdout={stdout:?}; stderr={stderr:?}"
    );
    assert!(
        stdout.contains("PROXY=http://webcodex:"),
        "shell must receive egress proxy env: {stdout:?}; stderr={stderr:?}"
    );
    assert!(
        stdout.contains("403"),
        "unlisted host must receive 403 from the egress proxy: {stdout:?}; stderr={stderr:?}"
    );
}

#[cfg(windows)]
fn wave2_policy_with_egress(mode: EgressMode) -> RunnerPolicy {
    let mut policy = RunnerPolicy::default();
    policy.allow_cwd_anywhere = true;
    policy.sandbox.mode = webcodex_core::security_plane::SandboxMode::ResourceLimitsOnly;
    policy.egress = EgressConfig {
        mode,
        allowed_hosts: if mode == EgressMode::Allowlist {
            vec!["allowed.example".to_string()]
        } else {
            Vec::new()
        },
        enforce_https_only: true,
        ..EgressConfig::default()
    };
    policy
}

#[cfg(windows)]
fn wave2_blocked_probe_host(mode: EgressMode) -> &'static str {
    match mode {
        EgressMode::Allowlist => "https://unlisted.example/",
        EgressMode::PublicOnly => "https://localhost/",
        other => panic!("unexpected egress mode {other:?}"),
    }
}

#[cfg(windows)]
fn wave2_job_context(
    cwd: &Path,
    validation_steps: Vec<String>,
) -> webcodex_core::runner_protocol::ShellJobContext {
    webcodex_core::runner_protocol::ShellJobContext {
        runtime_project_id: None,
        workflow_session_id: None,
        ssh_resource: None,
        project_cwd: None,
        cwd: Some(cwd.to_string_lossy().to_string()),
        purpose: Some("other".to_string()),
        shell: Some("configured".to_string()),
        command_preview: "test command".to_string(),
        validation_steps,
        validation: None,
        structured_execution: None,
    }
}

#[cfg(windows)]
fn wave2_collect_job_updates(
    rx: &mut tokio::sync::mpsc::Receiver<webcodex_core::runner_protocol::RunnerEnvelope>,
) -> Vec<webcodex_core::runner_protocol::RunnerJobUpdateRequest> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("JobUpdate collection runtime");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    let mut updates = Vec::new();
    loop {
        if updates.last().is_some_and(
            |update: &webcodex_core::runner_protocol::RunnerJobUpdateRequest| update.finished,
        ) {
            break;
        }
        match runtime.block_on(async { tokio::time::timeout_at(deadline, rx.recv()).await }) {
            Ok(Some(webcodex_core::runner_protocol::RunnerEnvelope::JobUpdate { payload })) => {
                updates.push(payload)
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    updates
}

#[cfg(windows)]
#[test]
fn wave2_pass1_async_shell_job_gets_egress_proxy_and_blocks_denied_host() {
    for mode in [EgressMode::Allowlist, EgressMode::PublicOnly] {
        let tmp = wave2_tempdir();
        let policy = wave2_policy_with_egress(mode);
        let shell = ShellConfig::default();
        let (sink, mut rx) = wave2_sink();
        let manager = super::job_manager::JobManager::new(1);
        let cwd = tmp.path();
        let blocked = wave2_blocked_probe_host(mode);
        let command = format!(
            "Write-Output ('PROXY=' + $env:HTTPS_PROXY + ';HTTP=' + $env:HTTP_PROXY + ';ALL=' + $env:ALL_PROXY + ';NO=' + $env:NO_PROXY); $out = & curl.exe -sS -v --max-time 8 {blocked} 2>&1 | Out-String; Write-Output ('CURL=' + ($out -replace \"`r?`n\", ' | '))"
        );
        let mut request = wave2_request("start_job", cwd, &command);
        request.request_id = format!("req-async-shell-{mode:?}");
        request.job_id = Some(format!("job-async-shell-{mode:?}"));
        request.timeout_secs = 20;
        request.job_context = Some(wave2_job_context(cwd, Vec::new()));
        manager.enqueue(
            sink,
            super::job_manager::PendingJobStart::from_wire(
                1,
                policy,
                shell,
                SshConfig::default(),
                cwd.join("registry"),
                request,
            ),
        );
        let updates = wave2_collect_job_updates(&mut rx);
        let terminal = updates
            .last()
            .unwrap_or_else(|| panic!("{mode:?}: async shell job produced no update"));
        let stdout = terminal
            .log_snapshot
            .as_ref()
            .map(|log| log.stdout.tail.as_str())
            .unwrap_or("");
        assert_eq!(
            terminal.status, "completed",
            "{mode:?}: terminal={terminal:?}; stdout={stdout:?}"
        );
        assert!(
            stdout.contains("PROXY=http://webcodex:"),
            "{mode:?}: async shell job must receive HTTPS_PROXY: {stdout:?}"
        );
        assert!(
            stdout.contains("HTTP=http://webcodex:"),
            "{mode:?}: async shell job must receive HTTP_PROXY: {stdout:?}"
        );
        assert!(
            stdout.contains("ALL=http://webcodex:"),
            "{mode:?}: async shell job must receive ALL_PROXY: {stdout:?}"
        );
        assert!(
            stdout.contains(";NO="),
            "{mode:?}: async shell job must receive NO_PROXY: {stdout:?}"
        );
        assert!(
            stdout.contains("403"),
            "{mode:?}: denied host must receive 403 from the egress proxy: {stdout:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn wave2_pass1_async_validation_job_steps_get_egress_proxy_and_block_denied_host() {
    for mode in [EgressMode::Allowlist, EgressMode::PublicOnly] {
        let tmp = wave2_tempdir();
        let policy = wave2_policy_with_egress(mode);
        let cwd = tmp.path();
        let bin = cwd.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let blocked = wave2_blocked_probe_host(mode);
        let script = format!(
            "@echo off\r\necho PROXY=%HTTPS_PROXY%;HTTP=%HTTP_PROXY%;ALL=%ALL_PROXY%;NO=%NO_PROXY%\r\ncurl.exe -sS -v --max-time 8 {blocked} 2>&1\r\nexit /b 0\r\n"
        );
        std::fs::write(bin.join("cargo.cmd"), script).expect("write fake cargo.cmd");
        let mut shell = ShellConfig::default();
        shell.path_prepend = vec![bin];
        let steps = vec![
            webcodex_core::runner_protocol::ShellJobValidationStep {
                name: "format".to_string(),
                program: "cargo".to_string(),
                args: vec!["fmt".to_string(), "--".to_string(), "--check".to_string()],
                env: Vec::new(),
            },
            webcodex_core::runner_protocol::ShellJobValidationStep {
                name: "check".to_string(),
                program: "cargo".to_string(),
                args: vec!["check".to_string(), "--all-targets".to_string()],
                env: Vec::new(),
            },
        ];
        let (sink, mut rx) = wave2_sink();
        let manager = super::job_manager::JobManager::new(1);
        let mut request = wave2_request(
            "start_validation_job",
            cwd,
            &serde_json::to_string(&steps).unwrap(),
        );
        request.request_id = format!("req-async-validation-{mode:?}");
        request.job_id = Some(format!("job-async-validation-{mode:?}"));
        request.timeout_secs = 30;
        request.job_context = Some(wave2_job_context(
            cwd,
            vec!["format".to_string(), "check".to_string()],
        ));
        manager.enqueue(
            sink,
            super::job_manager::PendingJobStart::from_wire(
                1,
                policy,
                shell,
                SshConfig::default(),
                cwd.join("registry"),
                request,
            ),
        );
        let updates = wave2_collect_job_updates(&mut rx);
        let terminal = updates
            .last()
            .unwrap_or_else(|| panic!("{mode:?}: async validation job produced no update"));
        let stdout = terminal
            .log_snapshot
            .as_ref()
            .map(|log| log.stdout.tail.as_str())
            .unwrap_or("");
        assert_eq!(
            terminal.status, "completed",
            "{mode:?}: terminal={terminal:?}; stdout={stdout:?}"
        );
        assert_eq!(
            stdout.matches("PROXY=http://webcodex:").count(),
            2,
            "{mode:?}: every validation step must receive HTTPS_PROXY: {stdout:?}"
        );
        assert!(
            stdout.contains("HTTP=http://webcodex:"),
            "{mode:?}: validation step must receive HTTP_PROXY: {stdout:?}"
        );
        assert!(
            stdout.contains("ALL=http://webcodex:"),
            "{mode:?}: validation step must receive ALL_PROXY: {stdout:?}"
        );
        assert!(
            stdout.contains(";NO="),
            "{mode:?}: validation step must receive NO_PROXY: {stdout:?}"
        );
        assert!(
            stdout.matches("403").count() >= 2,
            "{mode:?}: each validation step must get 403 for denied host: {stdout:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn wave2_pass1_local_persistent_shell_gets_egress_proxy_and_blocks_denied_host() {
    for mode in [EgressMode::Allowlist, EgressMode::PublicOnly] {
        let tmp = wave2_tempdir();
        let project = tmp.path().join("project");
        let projects = tmp.path().join("project-registry");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&projects).unwrap();
        let escaped = project.to_string_lossy().replace('\\', "\\\\");
        std::fs::write(
            projects.join("demo.toml"),
            format!("id = \"demo\"\npath = \"{escaped}\"\n"),
        )
        .unwrap();
        let mut policy = wave2_policy_with_egress(mode);
        policy.allow_cwd_anywhere = false;
        policy.allowed_roots = vec![project];
        let shell = ShellConfig::default();
        let manager =
            super::PersistentShellManager::new(&shell, super::SshConnectionPool::default());
        let shell_id = format!("wc_shell_wave2_egress_{mode:?}");
        let persistent_request = |action: &str, command: Option<&str>| {
            let mut request = wave2_request("persistent_shell", tmp.path(), "");
            request.persistent_shell =
                Some(webcodex_core::runner_protocol::PersistentShellRequest {
                    action: action.to_string(),
                    shell_id: shell_id.clone(),
                    workflow_session_id: "wc_sess_wave2_egress".to_string(),
                    runtime_project_id: "agent:ws-client:demo".to_string(),
                    cwd: None,
                    shell: None,
                    command: command.map(str::to_string),
                    timeout_secs: Some(10),
                    purpose: None,
                });
            request
        };
        let opened = manager.handle(
            &policy,
            &shell,
            &SshConfig::default(),
            1,
            &projects,
            &persistent_request("open", None),
        );
        assert_eq!(
            opened.shell_state, "running",
            "{mode:?}: persistent shell open failed: code={:?}, error={:?}",
            opened.error_code, opened.error
        );
        assert_eq!(manager.egress_proxy_count(), 1);
        let blocked = wave2_blocked_probe_host(mode);
        let command = format!(
            "Write-Output ('PROXY=' + $env:HTTPS_PROXY + ';HTTP=' + $env:HTTP_PROXY + ';ALL=' + $env:ALL_PROXY + ';NO=' + $env:NO_PROXY); $out = & curl.exe -sS -v --max-time 8 {blocked} 2>&1 | Out-String; Write-Output ('CURL=' + ($out -replace \"`r?`n\", ' | '))"
        );
        let exec = manager.handle(
            &policy,
            &shell,
            &SshConfig::default(),
            1,
            &projects,
            &persistent_request("exec", Some(&command)),
        );
        assert_eq!(
            exec.exit_code,
            Some(0),
            "{mode:?}: persistent shell exec failed: {exec:?}"
        );
        assert!(
            exec.stdout.contains("PROXY=http://webcodex:"),
            "{mode:?}: persistent shell must receive HTTPS_PROXY: {:?}",
            exec.stdout
        );
        assert!(
            exec.stdout.contains("HTTP=http://webcodex:"),
            "{mode:?}: persistent shell must receive HTTP_PROXY: {:?}",
            exec.stdout
        );
        assert!(
            exec.stdout.contains("ALL=http://webcodex:"),
            "{mode:?}: persistent shell must receive ALL_PROXY: {:?}",
            exec.stdout
        );
        assert!(
            exec.stdout.contains(";NO="),
            "{mode:?}: persistent shell must receive NO_PROXY: {:?}",
            exec.stdout
        );
        assert!(
            exec.stdout.contains("403"),
            "{mode:?}: denied host must receive 403 from the persistent shell proxy: {:?}",
            exec.stdout
        );
        let closed = manager.handle(
            &policy,
            &shell,
            &SshConfig::default(),
            1,
            &projects,
            &persistent_request("close", None),
        );
        assert_eq!(closed.shell_state, "closed", "{mode:?}: {closed:?}");
        assert_eq!(manager.egress_proxy_count(), 0);
    }
}

// ---------------------------------------------------------------------------
// Cross-crate spawn source audit
// ---------------------------------------------------------------------------

fn collect_rs_files(root: &Path, out: &mut Vec<PathBuf>) {
    if !root.exists() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn strip_cfg_test_blocks(source: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut skip_depth: i32 = 0;
    let mut pending_test_attr = false;
    let is_test_cfg_attr = |trimmed: &str| -> bool {
        if !trimmed.starts_with("#[cfg(") {
            return false;
        }
        // Match test-only cfg predicates, never `not(test)` production blocks.
        let lower = trimmed.to_ascii_lowercase();
        let body = lower
            .trim_start_matches("#[cfg(")
            .trim_end_matches(")]")
            .trim();
        if body == "test" {
            return true;
        }
        // Split top-level predicates and check for a bare `test` token.
        body.split(|c: char| c == '(' || c == ')' || c == ',')
            .any(|token| token.trim() == "test")
            && !body.contains("not(test")
    };
    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if skip_depth > 0 {
            skip_depth += line.matches('{').count() as i32;
            skip_depth -= line.matches('}').count() as i32;
            continue;
        }
        if is_test_cfg_attr(trimmed) {
            pending_test_attr = true;
            if trimmed.contains('{') {
                skip_depth = line.matches('{').count() as i32 - line.matches('}').count() as i32;
                pending_test_attr = false;
            }
            continue;
        }
        if pending_test_attr {
            if trimmed.contains('{') {
                skip_depth = line.matches('{').count() as i32 - line.matches('}').count() as i32;
                pending_test_attr = false;
            }
            continue;
        }
        lines.push((index + 1, line.to_string()));
    }
    lines
}

fn function_name_on_line(line: &str) -> Option<String> {
    let code = line.split("//").next().unwrap_or(line);
    let index = code.find("fn ")?;
    let name: String = code[index + 3..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

fn raw_process_spawn_kind(trimmed: &str) -> Option<&'static str> {
    if trimmed.starts_with("//") || trimmed.starts_with('*') {
        return None;
    }
    if trimmed.contains("Command::spawn") {
        return Some("Command::spawn");
    }
    if trimmed.contains(".spawn()") {
        return Some(".spawn()");
    }
    if let Some(position) = trimmed.find(".spawn(") {
        let after = &trimmed[position + ".spawn(".len()..];
        let thread_spawn = after.starts_with("||")
            || after.starts_with("move")
            || after.starts_with("async")
            || trimmed.contains("thread::")
            || trimmed.contains("Builder")
            || trimmed.contains("scope.spawn")
            || trimmed.contains("tokio::spawn")
            || trimmed.contains("runtime.spawn")
            || trimmed.contains("polling_dispatches");
        if !thread_spawn {
            return Some(".spawn(");
        }
    }
    if trimmed.contains(".status()") {
        let benign = trimmed.contains("response.status()")
            || trimmed.contains("resp.status()")
            || trimmed.contains("connection.status()")
            || trimmed.contains("server.connection")
            || trimmed.contains("self.status")
            || trimmed.contains("processes.status")
            || trimmed.contains("external_tools.status")
            || trimmed.contains("polling_dispatches")
            || trimmed.contains("LspServerStatus")
            || trimmed.contains("http_response.status()");
        if !benign {
            return Some(".status()");
        }
    }
    if trimmed.contains(".output()") {
        return Some(".output()");
    }
    None
}

#[test]
fn wave2_cross_crate_source_audit_has_no_unclassified_raw_command_spawns() {
    let runner_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = runner_manifest.parent().expect("crates dir");
    let roots = [
        runner_manifest.join("src"),
        crates_dir.join("webcodex-persistent-shell/src"),
        crates_dir.join("webcodex-lsp/src"),
        crates_dir.join("webcodex-browser/src"),
    ];
    // Narrow, exact (file, function) allowlist. Every other production process
    // spawn/status/output must route through ManagedChild policy or the shared
    // secret-scrubbing helpers.
    let allowlist: &[(&str, &str, &str)] = &[
        (
            "webcodex-runner/src/webcodex_runner/detached_job/supervisor.rs",
            "handoff_first_platform",
            "durable detached supervisor handoff spawns outside the Runner tree",
        ),
        (
            "webcodex-runner/src/webcodex_runner/detached_job/platform/unix.rs",
            "run_accepted_payload",
            "Unix detached payload fork/exec must be independent of Runner process tree",
        ),
        (
            "webcodex-persistent-shell/src/unix.rs",
            "spawn_shell_process",
            "Unix PTY persistent shell requires raw setsid/dup2 pre_exec setup",
        ),
        (
            "webcodex-runner/src/webcodex_runner/ssh.rs",
            "establish_control_socket",
            "OpenSSH control master startup uses scrubbed ssh_command directly",
        ),
        (
            "webcodex-runner/src/webcodex_runner/ssh.rs",
            "control_socket_healthy",
            "OpenSSH control socket check uses scrubbed ssh_command directly",
        ),
        (
            "webcodex-runner/src/webcodex_runner/ssh.rs",
            "retire_control_socket",
            "OpenSSH control master retirement uses scrubbed ssh_command directly",
        ),
        (
            "webcodex-runner/src/webcodex_runner/ssh.rs",
            "close_control_socket",
            "OpenSSH control master exit uses scrubbed ssh_command directly",
        ),
        (
            "webcodex-runner/src/webcodex_runner/ssh.rs",
            "control_master_pid",
            "OpenSSH control master pid probe uses scrubbed ssh_command directly",
        ),
        (
            "webcodex-runner/src/webcodex_runner/ssh.rs",
            "probe_ssh_version",
            "OpenSSH version probe uses scrubbed command directly",
        ),
        (
            "webcodex-runner/src/webcodex_runner/ssh.rs",
            "spawn_piped_ssh_child",
            "OpenSSH piped transport needs host agent/keys and PTY semantics",
        ),
        (
            "webcodex-runner/src/webcodex_runner/remote_shell.rs",
            "spawn",
            "Unix remote persistent shell wraps scrubbed ssh PTY with raw spawn",
        ),
        (
            "webcodex-runner/src/webcodex_runner/validation/validation_tree_helper.rs",
            "spawn_descendant",
            "test-only helper source compiled by validation tests, not linked into production",
        ),
        (
            "webcodex-lsp/src/supervisor.rs",
            "start",
            "LspCommand::spawn delegates to ManagedChild::spawn_with_policy",
        ),
        (
            "webcodex-runner/src/webcodex_runner/mcp_gateway.rs",
            "spawn",
            "std::thread::Builder chain line previously written as .spawn(work)",
        ),
        (
            "webcodex-runner/src/webcodex_runner/external_tools.rs",
            "spawn",
            "std::thread::Builder chain line if present",
        ),
    ];
    let mut files = Vec::new();
    for root in &roots {
        collect_rs_files(root, &mut files);
    }
    let mut violations = Vec::new();
    for file in files {
        let normalized = file.to_string_lossy().replace('\\', "/");
        if normalized.contains("/main_tests/")
            || normalized.contains("/transport_tests/")
            || normalized.contains("/job_manager_tests/")
            || normalized.contains("/tests/")
            || normalized.ends_with("_tests.rs")
            || normalized.ends_with("tests.rs")
            || normalized.contains("test_support")
            || normalized
                .rsplit('/')
                .next()
                .is_some_and(|name| name.starts_with("fake_"))
        {
            continue;
        }
        let short = normalized
            .split("crates/")
            .last()
            .unwrap_or(&normalized)
            .to_string();
        let Ok(source) = std::fs::read_to_string(&file) else {
            continue;
        };
        let mut current_fn = String::new();
        for (line_no, line) in strip_cfg_test_blocks(&source) {
            if let Some(name) = function_name_on_line(&line) {
                current_fn = name;
            }
            let trimmed = line.trim();
            let Some(kind) = raw_process_spawn_kind(trimmed) else {
                continue;
            };
            let allowed = allowlist.iter().any(|(allowed_file, allowed_fn, _)| {
                short == *allowed_file && current_fn == *allowed_fn
            });
            if !allowed {
                violations.push(format!(
                    "{short}:{line_no} [{current_fn}] {kind}: {trimmed}"
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "unclassified raw Command spawns found (add ManagedChild policy wiring or document exact (file, fn) allowlist):\n{}",
        violations.join("\n")
    );
}

#[test]
fn wave2_global_hot_runner_policy_inherited_by_background_worker_thread() {
    let tmp = wave2_tempdir();
    let mut policy = RunnerPolicy::default();
    policy.sandbox.mode = webcodex_core::security_plane::SandboxMode::OsSandbox;
    policy.sandbox.require_os_sandbox = true;
    let config = wave2_runner_config(policy.clone(), tmp.path().join("registry"));
    let _runtime =
        super::config::ReloadableRunnerConfig::new(config, tmp.path().join("runner.toml"));
    let guard = super::config::lock_global_policy_for_test();
    let previous = super::config::replace_global_hot_runner_policy(Some(policy));
    let worker = std::thread::spawn(|| {
        let active = super::config::active_spawn_policy()
            .expect("worker without ActivePolicyGuard inherits loaded Runner policy");
        assert_eq!(
            active.sandbox.mode,
            webcodex_core::security_plane::SandboxMode::OsSandbox
        );
        assert!(active.sandbox.require_os_sandbox);
        let options = super::config::default_process_spawn_options(None);
        let sandbox = options.sandbox.expect("spawn options carry sandbox");
        assert_eq!(
            sandbox.mode,
            webcodex_process::ProcessSandboxMode::OsSandbox
        );
        assert!(sandbox.require_os_sandbox);
    });
    let result = worker.join();
    super::config::replace_global_hot_runner_policy(previous);
    drop(guard);
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

fn wave2_lease(
    lease_id: &str,
    kind: SecretLeaseTargetKind,
    target_id: &str,
    project: &str,
) -> OpaqueSecretLeaseRef {
    let now = super::secret_leases::now_unix_secs();
    OpaqueSecretLeaseRef {
        lease_id: lease_id.to_string(),
        secret_ref: "provider-main.key".to_string(),
        target_kind: kind,
        target_id: target_id.to_string(),
        project: Some(project.to_string()),
        expires_at: now + 600,
        binding_digest: compute_secret_lease_binding_digest(
            "provider-main.key",
            &kind,
            target_id,
            Some(project),
        ),
    }
}

fn wave2_dispatch_security_context(
    lease: OpaqueSecretLeaseRef,
) -> webcodex_core::runner_protocol::ExecutionSecurityContext {
    webcodex_core::runner_protocol::ExecutionSecurityContext {
        sandbox_override: None,
        egress_policy: None,
        secret_lease: Some(lease),
    }
}

#[test]
fn wave2_dispatch_rejects_cross_target_secret_lease_but_shell_without_lease_runs() {
    let tmp = wave2_tempdir();
    let mut policy = RunnerPolicy::default();
    policy.allow_cwd_anywhere = true;
    policy.sandbox.mode = webcodex_core::security_plane::SandboxMode::ResourceLimitsOnly;
    policy.egress = EgressConfig {
        mode: EgressMode::Allowlist,
        allowed_hosts: vec!["allowed.example".to_string()],
        enforce_https_only: true,
        ..EgressConfig::default()
    };
    let cfg = wave2_runner_config(policy, tmp.path().join("registry"));
    let pdir = super::config::project_registry_dir(&cfg).unwrap();
    let runtime = Arc::new(super::config::ReloadableRunnerConfig::new(
        cfg.clone(),
        tmp.path().join("runner.toml"),
    ));
    let hot = runtime.snapshot();
    let jobs = super::job_manager::JobManager::new(1);
    let shells =
        super::PersistentShellManager::new(&cfg.shell, super::SshConnectionPool::default());
    let (sink, mut rx) = wave2_sink();
    let job_context: webcodex_core::runner_protocol::ShellJobContext =
        serde_json::from_value(serde_json::json!({
            "runtime_project_id":"project-1",
            "cwd": tmp.path().to_string_lossy(),
            "command_preview":"test"
        }))
        .unwrap();

    let mut shell_request = wave2_request("run_shell", tmp.path(), "echo hi");
    shell_request.request_id = "cross-target-shell".into();
    shell_request.job_context = Some(job_context.clone());
    shell_request.security_context = Some(wave2_dispatch_security_context(wave2_lease(
        "wc_lease_cross_target_shell",
        SecretLeaseTargetKind::McpProvider,
        "github",
        "project-1",
    )));
    assert!(super::dispatch::dispatch_request(
        &sink,
        &hot,
        &runtime,
        &jobs,
        &shells,
        &pdir,
        &super::LspSupervisor::default(),
        shell_request,
    )
    .unwrap());
    let shell_error = loop {
        match rx.try_recv().expect("shell lease rejection result") {
            webcodex_core::runner_protocol::RunnerEnvelope::Result { payload } => {
                break payload.result.error.unwrap_or_default()
            }
            _ => continue,
        }
    };
    assert!(
        shell_error.contains("secret_lease_rejected: lease_binding_mismatch"),
        "unexpected shell lease rejection: {shell_error}"
    );

    let mut mcp_request = wave2_request("mcp_gateway", tmp.path(), "");
    mcp_request.request_id = "cross-target-mcp".into();
    mcp_request.cwd = None;
    mcp_request.mcp_gateway = Some(
        webcodex_core::mcp_gateway::McpGatewayRequest::ProviderStatus {
            provider_id: "context7".into(),
            provider_instance_id: "inst".into(),
            include_diagnostics: false,
            allow_remote_diagnostics: false,
        },
    );
    mcp_request.security_context = Some(wave2_dispatch_security_context(wave2_lease(
        "wc_lease_cross_target_mcp",
        SecretLeaseTargetKind::McpProvider,
        "github",
        "project-1",
    )));
    assert!(super::dispatch::dispatch_request(
        &sink,
        &hot,
        &runtime,
        &jobs,
        &shells,
        &pdir,
        &super::LspSupervisor::default(),
        mcp_request,
    )
    .unwrap());
    let mcp_error = loop {
        match rx.try_recv().expect("mcp lease rejection result") {
            webcodex_core::runner_protocol::RunnerEnvelope::Result { payload } => {
                break payload.result.error.unwrap_or_default()
            }
            _ => continue,
        }
    };
    assert!(
        mcp_error.contains("secret_lease_rejected: lease_binding_mismatch"),
        "unexpected mcp lease rejection: {mcp_error}"
    );

    let mut ordinary_shell = wave2_request("run_process", tmp.path(), "");
    ordinary_shell.request_id = "ordinary-shell-no-lease".into();
    ordinary_shell.process = Some(webcodex_core::runner_protocol::ShellProcessArgv {
        executable: if cfg!(windows) {
            "where.exe".into()
        } else {
            "true".into()
        },
        args: if cfg!(windows) {
            vec!["cmd.exe".into()]
        } else {
            Vec::new()
        },
    });
    assert!(super::dispatch::dispatch_request(
        &sink,
        &hot,
        &runtime,
        &jobs,
        &shells,
        &pdir,
        &super::LspSupervisor::default(),
        ordinary_shell,
    )
    .unwrap());
    let ordinary_result = loop {
        match rx.try_recv().expect("ordinary shell result") {
            webcodex_core::runner_protocol::RunnerEnvelope::Result { payload } => {
                break payload.result;
            }
            _ => continue,
        }
    };
    assert!(
        ordinary_result.error.is_none(),
        "ordinary shell without lease must still run: {:?}",
        ordinary_result.error
    );
    assert_eq!(ordinary_result.exit_code, Some(0));
}

#[test]
fn wave2_desktop_mcp_private_env_source_is_allowed_only_for_mcp_providers() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let exe = std::env::current_exe().expect("current exe");
    let exe_toml = exe.to_string_lossy().replace('\\', "\\\\");
    let reg_toml = tmp.path().to_string_lossy().replace('\\', "\\\\");

    // Upgraded Desktop 0.5.3 runner.toml with WEBCODEX_DESKTOP_MCP_* source mapping
    // and omitted [policy.sandbox]/[policy.egress] must load cleanly.
    let valid_path = tmp.path().join("desktop-upgrade-runner.toml");
    std::fs::write(
        &valid_path,
        format!(
            r#"
server_url = "http://127.0.0.1:8787"
token = "wc_agent_desktop_upgrade_test"
client_id = "desktop-upgrade"
owner = "owner"
project_registry_dir = "{reg_toml}"
transport = "websocket"

[policy]
allow_raw_shell = true
allow_cwd_anywhere = false
allowed_roots = ["{reg_toml}"]

[[mcp.providers]]
id = "github"
name = "GitHub"
executable = "{exe_toml}"
args = []
[mcp.providers.env_from_env]
GITHUB_PERSONAL_ACCESS_TOKEN = "WEBCODEX_DESKTOP_MCP_GITHUB_0"
"#
        ),
    )
    .expect("write valid runner.toml");
    let loaded =
        super::config::load_config(&valid_path).expect("Desktop MCP source mapping must load");
    assert_eq!(loaded.mcp_gateway.providers.len(), 1);

    // MCP provider destination must NEVER target the private Desktop MCP namespace.
    let bad_mcp_dest = tmp.path().join("bad-mcp-dest.toml");
    std::fs::write(
        &bad_mcp_dest,
        format!(
            r#"
server_url = "http://127.0.0.1:8787"
token = "wc_agent_desktop_upgrade_test"
client_id = "desktop-upgrade"
owner = "owner"
project_registry_dir = "{reg_toml}"

[[mcp.providers]]
id = "github"
name = "GitHub"
executable = "{exe_toml}"
args = []
[mcp.providers.env_from_env]
WEBCODEX_DESKTOP_MCP_LEAK = "SOME_SOURCE"
"#
        ),
    )
    .expect("write bad mcp dest");
    assert!(super::config::load_config(&bad_mcp_dest).is_err());

    // ACP agents must NEVER map Desktop's private MCP credential sources.
    let bad_acp_src = tmp.path().join("bad-acp-src.toml");
    std::fs::write(
        &bad_acp_src,
        format!(
            r#"
server_url = "http://127.0.0.1:8787"
token = "wc_agent_desktop_upgrade_test"
client_id = "desktop-upgrade"
owner = "owner"
project_registry_dir = "{reg_toml}"

[[acp.agents]]
id = "codex"
name = "Codex"
executable = "{exe_toml}"
args = []
[acp.agents.env_from_env]
STOLEN_TOKEN = "WEBCODEX_DESKTOP_MCP_GITHUB_0"
"#
        ),
    )
    .expect("write bad acp src");
    assert!(super::config::load_config(&bad_acp_src).is_err());

    // Ordinary shell/job inheritance still rejects WEBCODEX_DESKTOP_MCP_* even if allowlisted.
    assert!(super::shell::is_never_allowlistable_env_key(
        "WEBCODEX_DESKTOP_MCP_GITHUB_0"
    ));
}

#[test]
fn wave3_spawn_options_wire_git_metadata_protection() {
    let dir = wave2_tempdir();
    let root = dir.path();
    let source = root.join("source");
    let worktree = root.join("managed");
    let source_git = source.join(".git");
    let worktree_gitdir = source_git.join("worktrees").join("managed");
    std::fs::create_dir_all(&worktree_gitdir).unwrap();
    std::fs::create_dir_all(&worktree).unwrap();
    std::fs::write(worktree_gitdir.join("commondir"), "../..\n").unwrap();
    std::fs::write(
        worktree.join(".git"),
        format!("gitdir: {}\n", worktree_gitdir.display()),
    )
    .unwrap();

    let policy = RunnerPolicy::default();
    let worktree_options = policy.spawn_options(Some(&worktree), Vec::new());
    let worktree_spec = worktree_options.sandbox.expect("sandbox spec");
    assert!(worktree_spec.protect_git_metadata);
    assert_eq!(
        worktree_spec.source_git_dir.as_deref(),
        Some(std::fs::canonicalize(&source_git).unwrap().as_path())
    );

    let repo_options = policy.spawn_options(Some(&source), Vec::new());
    let repo_spec = repo_options.sandbox.expect("sandbox spec");
    assert!(repo_spec.protect_git_metadata);
    assert_eq!(repo_spec.source_git_dir, None);

    let no_project = policy.spawn_options(None, Vec::new());
    let no_project_spec = no_project.sandbox.expect("sandbox spec");
    assert!(!no_project_spec.protect_git_metadata);
    assert_eq!(no_project_spec.source_git_dir, None);
}
