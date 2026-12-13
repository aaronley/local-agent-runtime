use super::*;
use crate::webcodex_runner::config::{McpGatewayConfig, McpGatewayProviderConfig};
use crate::webcodex_runner::mcp_gateway::McpGatewayManager;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use webcodex_core::mcp_gateway::{
    validate_response_for_request, McpGatewayContent, McpGatewayDispatchState,
    McpGatewayProviderPhase, McpGatewayProviderState, McpGatewayRequest, McpGatewayResponsePayload,
    McpGatewaySchemaObservation, McpGatewayTransportKind,
};

struct RecordedHttpRequest {
    method: String,
    headers: BTreeMap<String, String>,
    body: String,
}

#[derive(Clone, Copy)]
enum HttpMockScenario {
    Context7StatelessSse,
    StatefulJsonPaginated,
    AuthCheck,
    Redirect302,
    Unauthorized401,
    UnsupportedProtocolVersion,
    DisconnectOnToolsCall,
    OversizedSsePayload,
}

struct LocalTlsMcpServer {
    addr: SocketAddr,
    cert_der: Vec<u8>,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    tools_call_count: Arc<AtomicUsize>,
    delete_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl LocalTlsMcpServer {
    fn start(domain: &str, scenario: HttpMockScenario) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified = rcgen::generate_simple_self_signed(vec![domain.to_string()]).unwrap();
        let cert_der = certified.cert.der().to_vec();
        let key_der = certified.key_pair.serialize_der();
        let server_config = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
                )
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let tools_call_count = Arc::new(AtomicUsize::new(0));
        let delete_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let reqs_bg = Arc::clone(&requests);
        let calls_bg = Arc::clone(&tools_call_count);
        let deletes_bg = Arc::clone(&delete_count);
        let stop_bg = Arc::clone(&stop);

        let thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let cfg = Arc::clone(&server_config);
                        let reqs = Arc::clone(&reqs_bg);
                        let calls = Arc::clone(&calls_bg);
                        let deletes = Arc::clone(&deletes_bg);
                        let stop_conn = Arc::clone(&stop_bg);
                        thread::spawn(move || {
                            serve_tls_connection(
                                stream, cfg, scenario, reqs, calls, deletes, stop_conn,
                            );
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            cert_der,
            requests,
            tools_call_count,
            delete_count,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for LocalTlsMcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_request<R: Read>(stream: &mut R) -> Option<RecordedHttpRequest> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if raw.len() > 64 * 1024 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end - 4]);
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let method = request_line.split_whitespace().next()?.to_string();
    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let mut body_bytes = raw[header_end..].to_vec();
    while body_bytes.len() < content_length {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => body_bytes.extend_from_slice(&buf[..n]),
            Err(_) => return None,
        }
    }
    body_bytes.truncate(content_length);
    Some(RecordedHttpRequest {
        method,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

fn write_http_response<W: Write>(
    stream: &mut W,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn sse_frame(payload: &Value) -> Vec<u8> {
    format!("event: message\ndata: {}\n\n", payload).into_bytes()
}

fn serve_tls_connection(
    tcp: std::net::TcpStream,
    server_config: Arc<rustls::ServerConfig>,
    scenario: HttpMockScenario,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    tools_call_count: Arc<AtomicUsize>,
    delete_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    let Ok(conn) = rustls::ServerConnection::new(server_config) else {
        return;
    };
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    while !stop.load(Ordering::SeqCst) {
        let Some(req) = read_http_request(&mut tls) else {
            return;
        };
        let method = req.method.clone();
        let headers = req.headers.clone();
        let body = req.body.clone();
        requests.lock().unwrap_or_else(|p| p.into_inner()).push(req);

        if method == "DELETE" {
            delete_count.fetch_add(1, Ordering::SeqCst);
            let _ = write_http_response(&mut tls, "204 No Content", &[], b"");
            return;
        }

        match scenario {
            HttpMockScenario::Redirect302 => {
                let _ = write_http_response(
                    &mut tls,
                    "302 Found",
                    &[("Location", "https://127.0.0.1/redirected")],
                    b"",
                );
                return;
            }
            HttpMockScenario::Unauthorized401 => {
                let _ = write_http_response(
                    &mut tls,
                    "401 Unauthorized",
                    &[("Content-Type", "text/plain")],
                    b"upstream-secret-auth-error-detail",
                );
                return;
            }
            _ => {}
        }

        let rpc: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let rpc_method = rpc.get("method").and_then(Value::as_str).unwrap_or("");
        let id = rpc.get("id").cloned();

        if matches!(scenario, HttpMockScenario::AuthCheck) {
            let auth_ok = headers
                .get("authorization")
                .is_some_and(|v| v == "Bearer canary-bearer-secret-99");
            let custom_ok = headers
                .get("x-context7-key")
                .is_some_and(|v| v == "canary-header-secret-77");
            if !auth_ok || !custom_ok {
                let _ = write_http_response(&mut tls, "403 Forbidden", &[], b"forbidden");
                return;
            }
        }

        match rpc_method {
            "initialize" => {
                let version = match scenario {
                    HttpMockScenario::StatefulJsonPaginated => "2025-06-18",
                    HttpMockScenario::UnsupportedProtocolVersion => "2099-01-01",
                    _ => "2025-11-25",
                };
                let reply = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": version,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": { "name": "Context7", "version": "4.9.9" }
                    }
                });
                match scenario {
                    HttpMockScenario::StatefulJsonPaginated => {
                        let bytes = serde_json::to_vec(&reply).unwrap();
                        let _ = write_http_response(
                            &mut tls,
                            "200 OK",
                            &[
                                ("Content-Type", "application/json"),
                                ("Mcp-Session-Id", "sess-streamable-42"),
                            ],
                            &bytes,
                        );
                    }
                    _ => {
                        let bytes = sse_frame(&reply);
                        let _ = write_http_response(
                            &mut tls,
                            "200 OK",
                            &[("Content-Type", "text/event-stream")],
                            &bytes,
                        );
                    }
                }
            }
            "notifications/initialized" => {
                let _ = write_http_response(&mut tls, "202 Accepted", &[], b"");
            }
            "tools/list" => match scenario {
                HttpMockScenario::StatefulJsonPaginated => {
                    let cursor = rpc.pointer("/params/cursor").and_then(Value::as_str);
                    let reply = if cursor.is_none() {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [{
                                    "name": "resolve-library-id",
                                    "description": "Resolve library ID",
                                    "inputSchema": { "type": "object" }
                                }],
                                "nextCursor": "page-2"
                            }
                        })
                    } else {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [{
                                    "name": "query-docs",
                                    "description": "Query docs",
                                    "inputSchema": { "type": "object" }
                                }]
                            }
                        })
                    };
                    let bytes = serde_json::to_vec(&reply).unwrap();
                    let _ = write_http_response(
                        &mut tls,
                        "200 OK",
                        &[("Content-Type", "application/json")],
                        &bytes,
                    );
                }
                HttpMockScenario::OversizedSsePayload => {
                    let huge = "x".repeat(MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES + 128);
                    let body = format!("event: message\ndata: {{\"pad\":\"{huge}\"}}\n\n");
                    let _ = write_http_response(
                        &mut tls,
                        "200 OK",
                        &[("Content-Type", "text/event-stream")],
                        body.as_bytes(),
                    );
                }
                _ => {
                    let reply = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [
                                {
                                    "name": "resolve-library-id",
                                    "description": "Resolve library ID",
                                    "inputSchema": { "type": "object" }
                                },
                                {
                                    "name": "query-docs",
                                    "description": "Query Context7 docs",
                                    "inputSchema": { "type": "object" }
                                }
                            ]
                        }
                    });
                    let bytes = sse_frame(&reply);
                    let _ = write_http_response(
                        &mut tls,
                        "200 OK",
                        &[("Content-Type", "text/event-stream")],
                        &bytes,
                    );
                }
            },
            "tools/call" => {
                tools_call_count.fetch_add(1, Ordering::SeqCst);
                if matches!(scenario, HttpMockScenario::DisconnectOnToolsCall) {
                    let _ = tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\nevent: message\n",
                    );
                    let _ = tls.flush();
                    return;
                }
                let reply = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": "Tokio task::spawn documentation over Streamable HTTP"
                        }],
                        "isError": false
                    }
                });
                let bytes = sse_frame(&reply);
                let _ = write_http_response(
                    &mut tls,
                    "200 OK",
                    &[("Content-Type", "text/event-stream")],
                    &bytes,
                );
            }
            _ => {
                let _ = write_http_response(&mut tls, "400 Bad Request", &[], b"unknown");
            }
        }
        return;
    }
}

fn http_provider_config(
    id: &str,
    url: &str,
    bearer_token_env: Option<&str>,
    headers_from_env: BTreeMap<String, String>,
) -> McpGatewayProviderConfig {
    McpGatewayProviderConfig {
        id: id.to_string(),
        name: format!("Remote {id}"),
        transport: McpGatewayTransportKind::StreamableHttp,
        executable: String::new(),
        args: Vec::new(),
        cwd: None,
        env_from_env: BTreeMap::new(),
        url: Some(url.to_string()),
        bearer_token_env: bearer_token_env.map(str::to_string),
        headers_from_env,
        timeout_secs: Some(10),
    }
}

fn manager_for(providers: Vec<McpGatewayProviderConfig>) -> McpGatewayManager {
    McpGatewayManager::new(&McpGatewayConfig {
        request_timeout_secs: 10,
        max_tool_description_bytes: 64 * 1024,
        providers,
    })
}

fn query_docs_schema() -> McpGatewaySchemaObservation {
    McpGatewaySchemaObservation {
        input_schema: json!({ "type": "object" }),
        output_schema: None,
        annotations: None,
    }
}

#[test]
fn streamable_http_url_rejects_non_https_userinfo_fragment_and_private_hosts() {
    for blocked in [
        "",
        "http://mcp.context7.com/mcp",
        "file:///etc/passwd",
        "https://user:pass@mcp.context7.com/mcp",
        "https://mcp.context7.com/mcp#frag",
        "https://mcp.context7.com:0/mcp",
        "https://localhost/mcp",
        "https://api.localhost/mcp",
        "https://service.local/mcp",
        "https://metadata.internal/mcp",
        "https://router.home.arpa/mcp",
        "https://127.0.0.1/mcp",
        "https://10.0.0.1/mcp",
        "https://172.16.0.1/mcp",
        "https://192.168.1.1/mcp",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/mcp",
        "https://198.18.0.237/mcp",
        "https://0.0.0.0/mcp",
        "https://224.0.0.1/mcp",
        "https://[::1]/mcp",
        "https://[fc00::1]/mcp",
        "https://[fe80::1]/mcp",
        "https://[::ffff:127.0.0.1]/mcp",
        "https://[::ffff:169.254.169.254]/mcp",
        "https://[2001:db8::1]/mcp",
    ] {
        assert!(
            validate_streamable_http_url_static(blocked).is_err(),
            "expected SSRF URL validation to reject {blocked}"
        );
    }

    assert!(validate_streamable_http_url_static("https://mcp.context7.com/mcp").is_ok());
    assert!(validate_streamable_http_url_static("https://1.1.1.1/mcp").is_ok());
}

#[test]
fn streamable_http_dns_blocks_non_public_and_mixed_records_before_connect() {
    let cases: [(&str, Vec<IpAddr>, &str); 7] = [
        (
            "dns-rfc2544.context7.test",
            vec![IpAddr::V4(Ipv4Addr::new(198, 18, 0, 237))],
            "provider_endpoint_blocked",
        ),
        (
            "dns-loopback.context7.test",
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            "provider_endpoint_blocked",
        ),
        (
            "dns-private.context7.test",
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))],
            "provider_endpoint_blocked",
        ),
        (
            "dns-imds.context7.test",
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            "provider_endpoint_blocked",
        ),
        (
            "dns-ipv6-mapped.context7.test",
            vec![IpAddr::V6("::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap())],
            "provider_endpoint_blocked",
        ),
        (
            "dns-mixed.context7.test",
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            ],
            "provider_endpoint_blocked",
        ),
        ("dns-empty.context7.test", vec![], "provider_dns_failed"),
    ];

    for (domain, ips, expected_code) in cases {
        let _guard = install_test_http_override(TestHttpOverride {
            domain: domain.to_string(),
            resolved_ips: Some(ips),
            pinned_loopback: None,
            extra_root_cert_der: None,
        });
        let url = format!("https://{domain}/mcp");
        let manager = manager_for(vec![http_provider_config(
            "remote",
            &url,
            None,
            BTreeMap::new(),
        )]);
        let provider = manager.provider_inventory().pop().unwrap();
        let response = manager.handle(McpGatewayRequest::ToolsList {
            provider_id: provider.provider_id.clone(),
            provider_instance_id: provider.provider_instance_id.clone(),
        });
        assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
        assert_eq!(
            response.error.as_ref().unwrap().code,
            expected_code,
            "{domain}"
        );
    }
}

#[test]
fn streamable_http_stateless_sse_initialize_list_call_and_rolling_diagnostics() {
    let domain = "sse-ok.context7.test";
    let server = LocalTlsMcpServer::start(domain, HttpMockScenario::Context7StatelessSse);
    let _guard = install_test_http_override(TestHttpOverride {
        domain: domain.to_string(),
        resolved_ips: None,
        pinned_loopback: Some(server.addr),
        extra_root_cert_der: Some(server.cert_der.clone()),
    });

    let url = format!("https://{domain}:{}/mcp", server.addr.port());
    let manager = manager_for(vec![http_provider_config(
        "context7",
        &url,
        None,
        BTreeMap::new(),
    )]);
    let provider = manager.provider_inventory().pop().unwrap();

    // Pre-start status works for both new and legacy Servers.
    let status_req_new = McpGatewayRequest::ProviderStatus {
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
        include_diagnostics: true,
        allow_remote_diagnostics: true,
    };
    let status_before = manager.handle(status_req_new.clone());
    validate_response_for_request(&status_req_new, &status_before).unwrap();

    let listed = manager.handle(McpGatewayRequest::ToolsList {
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
    });
    assert!(listed.error.is_none(), "{listed:?}");
    let Some(McpGatewayResponsePayload::Tools { tools }) = listed.payload else {
        panic!("expected tools payload");
    };
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].name, "resolve-library-id");
    assert_eq!(tools[1].name, "query-docs");

    let called = manager.handle(McpGatewayRequest::ToolsCall {
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
        name: "query-docs".to_string(),
        arguments: json!({"libraryId": "/tokio-rs/tokio", "query": "spawn"}),
        expected_schema: query_docs_schema(),
        allow_resource_links: true,
        allow_embedded_resources: true,
    });
    assert!(called.error.is_none(), "{called:?}");
    let Some(McpGatewayResponsePayload::ToolResult { result }) = called.payload else {
        panic!("expected tool result");
    };
    assert!(!result.is_error);
    match &result.content[0] {
        McpGatewayContent::Text { text, .. } => {
            assert!(text.contains("Tokio task::spawn"));
        }
        other => panic!("unexpected content: {other:?}"),
    }

    // Updated Server receives honest remote diagnostics (process_alive = false).
    let status_after = manager.handle(status_req_new.clone());
    validate_response_for_request(&status_req_new, &status_after).unwrap();
    let Some(McpGatewayResponsePayload::ProviderStatus {
        state: McpGatewayProviderState::Healthy,
        diagnostics: Some(diag),
    }) = status_after.payload
    else {
        panic!("unexpected status: {status_after:?}");
    };
    assert_eq!(
        diag.transport,
        Some(McpGatewayTransportKind::StreamableHttp)
    );
    assert_eq!(diag.phase, McpGatewayProviderPhase::Ready);
    assert!(!diag.process_alive);
    assert!(diag.transport_connected);
    assert!(diag.protocol_initialized);
    assert!(diag.tools_discovered);
    assert_eq!(
        diag.negotiated_protocol_version.as_deref(),
        Some("2025-11-25")
    );
    assert!(diag.last_successful_call_unix_ms.is_some());

    // Older Server (allow_remote_diagnostics = false) gets coarse Healthy without incompatible diagnostics.
    let status_req_legacy = McpGatewayRequest::ProviderStatus {
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
        include_diagnostics: true,
        allow_remote_diagnostics: false,
    };
    let status_legacy = manager.handle(status_req_legacy.clone());
    validate_response_for_request(&status_req_legacy, &status_legacy).unwrap();
    let Some(McpGatewayResponsePayload::ProviderStatus {
        state: McpGatewayProviderState::Healthy,
        diagnostics: None,
    }) = status_legacy.payload
    else {
        panic!("unexpected legacy status: {status_legacy:?}");
    };

    // Confirm MCP-Protocol-Version header was sent on post-initialize requests.
    let reqs = server.requests.lock().unwrap();
    assert!(reqs.len() >= 4);
    assert!(reqs
        .iter()
        .skip(1)
        .all(|r| r.headers.get("mcp-protocol-version").map(String::as_str) == Some("2025-11-25")));
}

#[test]
fn streamable_http_stateful_json_pagination_session_header_and_delete_on_retire() {
    let domain = "stateful-json.context7.test";
    let server = LocalTlsMcpServer::start(domain, HttpMockScenario::StatefulJsonPaginated);
    let _guard = install_test_http_override(TestHttpOverride {
        domain: domain.to_string(),
        resolved_ips: None,
        pinned_loopback: Some(server.addr),
        extra_root_cert_der: Some(server.cert_der.clone()),
    });

    let url = format!("https://{domain}:{}/mcp", server.addr.port());
    let manager = manager_for(vec![http_provider_config(
        "context7-json",
        &url,
        None,
        BTreeMap::new(),
    )]);
    let provider = manager.provider_inventory().pop().unwrap();
    let listed = manager.handle(McpGatewayRequest::ToolsList {
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
    });
    assert!(listed.error.is_none(), "{listed:?}");
    let Some(McpGatewayResponsePayload::Tools { tools }) = listed.payload else {
        panic!("expected tools");
    };
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["resolve-library-id", "query-docs"]);

    // Shutdown sends best-effort DELETE with Mcp-Session-Id.
    manager.shutdown();
    assert_eq!(server.delete_count.load(Ordering::SeqCst), 1);

    let reqs = server.requests.lock().unwrap();
    let delete_req = reqs.iter().find(|r| r.method == "DELETE").unwrap();
    assert_eq!(
        delete_req.headers.get("mcp-session-id").map(String::as_str),
        Some("sess-streamable-42")
    );
    assert!(reqs.iter().filter(|r| r.method == "POST").skip(1).all(|r| r
        .headers
        .get("mcp-session-id")
        .map(String::as_str)
        == Some("sess-streamable-42")));
}

#[test]
fn streamable_http_injects_secret_headers_from_env_without_leaking_values() {
    let bearer_env = "WC_TEST_C7_BEARER_SECRET";
    let header_env = "WC_TEST_C7_CUSTOM_SECRET";
    let bearer_val = "canary-bearer-secret-99";
    let header_val = "canary-header-secret-77";
    std::env::set_var(bearer_env, bearer_val);
    std::env::set_var(header_env, header_val);

    let domain = "auth-secret.context7.test";
    let server = LocalTlsMcpServer::start(domain, HttpMockScenario::AuthCheck);
    let _guard = install_test_http_override(TestHttpOverride {
        domain: domain.to_string(),
        resolved_ips: None,
        pinned_loopback: Some(server.addr),
        extra_root_cert_der: Some(server.cert_der.clone()),
    });

    let url = format!("https://{domain}:{}/mcp", server.addr.port());
    let manager = manager_for(vec![http_provider_config(
        "context7-auth",
        &url,
        Some(bearer_env),
        BTreeMap::from([("X-Context7-Key".to_string(), header_env.to_string())]),
    )]);
    let inventory = manager.provider_inventory();
    let inv_json = serde_json::to_string(&inventory).unwrap();
    assert!(!inv_json.contains(bearer_val));
    assert!(!inv_json.contains(header_val));
    assert!(!inv_json.contains(bearer_env));
    assert!(!inv_json.contains(header_env));

    let provider = inventory.into_iter().next().unwrap();
    let listed = manager.handle(McpGatewayRequest::ToolsList {
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
    });
    assert!(listed.error.is_none(), "{listed:?}");

    let status = manager.handle(McpGatewayRequest::ProviderStatus {
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
        include_diagnostics: true,
        allow_remote_diagnostics: true,
    });
    let status_json = serde_json::to_string(&status).unwrap();
    assert!(!status_json.contains(bearer_val));
    assert!(!status_json.contains(header_val));

    std::env::remove_var(bearer_env);
    std::env::remove_var(header_env);

    // Missing env fails closed before any network call.
    let manager_missing = manager_for(vec![http_provider_config(
        "context7-missing",
        &url,
        Some("WC_TEST_C7_DEFINITELY_UNSET_ENV"),
        BTreeMap::new(),
    )]);
    let missing_provider = manager_missing.provider_inventory().pop().unwrap();
    let reqs_before = server.requests.lock().unwrap().len();
    let resp = manager_missing.handle(McpGatewayRequest::ToolsList {
        provider_id: missing_provider.provider_id,
        provider_instance_id: missing_provider.provider_instance_id,
    });
    assert_eq!(resp.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(resp.error.as_ref().unwrap().code, "provider_env_missing");
    assert_eq!(server.requests.lock().unwrap().len(), reqs_before);
}

#[test]
fn streamable_http_enforces_tls_verification_and_rejects_untrusted_cert() {
    let domain = "tls-untrusted.context7.test";
    let server = LocalTlsMcpServer::start(domain, HttpMockScenario::Context7StatelessSse);
    // Deliberately omit extra_root_cert_der so rustls webpki verification fails.
    let _guard = install_test_http_override(TestHttpOverride {
        domain: domain.to_string(),
        resolved_ips: None,
        pinned_loopback: Some(server.addr),
        extra_root_cert_der: None,
    });

    let url = format!("https://{domain}:{}/mcp", server.addr.port());
    let manager = manager_for(vec![http_provider_config(
        "context7-tls",
        &url,
        None,
        BTreeMap::new(),
    )]);
    let provider = manager.provider_inventory().pop().unwrap();
    let response = manager.handle(McpGatewayRequest::ToolsList {
        provider_id: provider.provider_id.clone(),
        provider_instance_id: provider.provider_instance_id.clone(),
    });
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(
        response.error.as_ref().unwrap().code,
        "provider_tls_failed",
        "{response:?}"
    );
}

#[test]
fn streamable_http_rejects_redirects_auth_errors_unsupported_versions_and_oversized_sse() {
    // 1. 302 redirect rejected without following.
    {
        let domain = "redirect.context7.test";
        let server = LocalTlsMcpServer::start(domain, HttpMockScenario::Redirect302);
        let _guard = install_test_http_override(TestHttpOverride {
            domain: domain.to_string(),
            resolved_ips: None,
            pinned_loopback: Some(server.addr),
            extra_root_cert_der: Some(server.cert_der.clone()),
        });
        let url = format!("https://{domain}:{}/mcp", server.addr.port());
        let manager = manager_for(vec![http_provider_config("r", &url, None, BTreeMap::new())]);
        let provider = manager.provider_inventory().pop().unwrap();
        let resp = manager.handle(McpGatewayRequest::ToolsList {
            provider_id: provider.provider_id,
            provider_instance_id: provider.provider_instance_id,
        });
        assert_eq!(resp.dispatch_state, McpGatewayDispatchState::NotStarted);
        assert_eq!(
            resp.error.as_ref().unwrap().code,
            "provider_redirect_blocked"
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    // 2. 401 unauthorized rejected without reflecting response body.
    {
        let domain = "auth401.context7.test";
        let server = LocalTlsMcpServer::start(domain, HttpMockScenario::Unauthorized401);
        let _guard = install_test_http_override(TestHttpOverride {
            domain: domain.to_string(),
            resolved_ips: None,
            pinned_loopback: Some(server.addr),
            extra_root_cert_der: Some(server.cert_der.clone()),
        });
        let url = format!("https://{domain}:{}/mcp", server.addr.port());
        let manager = manager_for(vec![http_provider_config("a", &url, None, BTreeMap::new())]);
        let provider = manager.provider_inventory().pop().unwrap();
        let resp = manager.handle(McpGatewayRequest::ToolsList {
            provider_id: provider.provider_id,
            provider_instance_id: provider.provider_instance_id,
        });
        assert_eq!(resp.dispatch_state, McpGatewayDispatchState::NotStarted);
        assert_eq!(
            resp.error.as_ref().unwrap().code,
            "provider_http_auth_failed"
        );
        assert!(!serde_json::to_string(&resp)
            .unwrap()
            .contains("upstream-secret-auth-error-detail"));
    }

    // 3. Unsupported protocol version rejected before notifications/initialized.
    {
        let domain = "badver.context7.test";
        let server = LocalTlsMcpServer::start(domain, HttpMockScenario::UnsupportedProtocolVersion);
        let _guard = install_test_http_override(TestHttpOverride {
            domain: domain.to_string(),
            resolved_ips: None,
            pinned_loopback: Some(server.addr),
            extra_root_cert_der: Some(server.cert_der.clone()),
        });
        let url = format!("https://{domain}:{}/mcp", server.addr.port());
        let manager = manager_for(vec![http_provider_config("v", &url, None, BTreeMap::new())]);
        let provider = manager.provider_inventory().pop().unwrap();
        let resp = manager.handle(McpGatewayRequest::ToolsList {
            provider_id: provider.provider_id,
            provider_instance_id: provider.provider_instance_id,
        });
        assert_eq!(resp.dispatch_state, McpGatewayDispatchState::NotStarted);
        assert_eq!(
            resp.error.as_ref().unwrap().code,
            "provider_protocol_version_unsupported"
        );
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    // 4. Oversized SSE payload rejected with provider_message_too_large.
    {
        let domain = "oversize.context7.test";
        let server = LocalTlsMcpServer::start(domain, HttpMockScenario::OversizedSsePayload);
        let _guard = install_test_http_override(TestHttpOverride {
            domain: domain.to_string(),
            resolved_ips: None,
            pinned_loopback: Some(server.addr),
            extra_root_cert_der: Some(server.cert_der.clone()),
        });
        let url = format!("https://{domain}:{}/mcp", server.addr.port());
        let manager = manager_for(vec![http_provider_config("o", &url, None, BTreeMap::new())]);
        let provider = manager.provider_inventory().pop().unwrap();
        let resp = manager.handle(McpGatewayRequest::ToolsList {
            provider_id: provider.provider_id,
            provider_instance_id: provider.provider_instance_id,
        });
        assert_eq!(
            resp.error.as_ref().unwrap().code,
            "provider_message_too_large"
        );
    }
}

#[test]
fn streamable_http_disconnect_during_tools_call_returns_outcome_unknown_without_replay_and_isolates_peers(
) {
    let bad_domain = "drop-call.context7.test";
    let bad_server = LocalTlsMcpServer::start(bad_domain, HttpMockScenario::DisconnectOnToolsCall);
    let _bad_guard = install_test_http_override(TestHttpOverride {
        domain: bad_domain.to_string(),
        resolved_ips: None,
        pinned_loopback: Some(bad_server.addr),
        extra_root_cert_der: Some(bad_server.cert_der.clone()),
    });

    let ok_domain = "peer-ok.context7.test";
    let ok_server = LocalTlsMcpServer::start(ok_domain, HttpMockScenario::Context7StatelessSse);
    let _ok_guard = install_test_http_override(TestHttpOverride {
        domain: ok_domain.to_string(),
        resolved_ips: None,
        pinned_loopback: Some(ok_server.addr),
        extra_root_cert_der: Some(ok_server.cert_der.clone()),
    });

    let bad_url = format!("https://{bad_domain}:{}/mcp", bad_server.addr.port());
    let ok_url = format!("https://{ok_domain}:{}/mcp", ok_server.addr.port());
    let manager = manager_for(vec![
        http_provider_config("failing-remote", &bad_url, None, BTreeMap::new()),
        http_provider_config("healthy-remote", &ok_url, None, BTreeMap::new()),
    ]);
    let inv = manager.provider_inventory();
    let bad_provider = inv
        .iter()
        .find(|p| p.provider_id == "failing-remote")
        .unwrap()
        .clone();
    let ok_provider = inv
        .iter()
        .find(|p| p.provider_id == "healthy-remote")
        .unwrap()
        .clone();

    let call = manager.handle(McpGatewayRequest::ToolsCall {
        provider_id: bad_provider.provider_id.clone(),
        provider_instance_id: bad_provider.provider_instance_id.clone(),
        name: "query-docs".to_string(),
        arguments: json!({"libraryId": "/tokio-rs/tokio", "query": "spawn"}),
        expected_schema: query_docs_schema(),
        allow_resource_links: true,
        allow_embedded_resources: true,
    });
    assert_eq!(call.dispatch_state, McpGatewayDispatchState::OutcomeUnknown);
    assert_eq!(call.error.as_ref().unwrap().code, "provider_eof");
    assert_eq!(
        bad_server.tools_call_count.load(Ordering::SeqCst),
        1,
        "effectful tools/call must never be replayed automatically on disconnect"
    );

    // Status reflects retired/failed connection with valid remote diagnostics.
    let status_req = McpGatewayRequest::ProviderStatus {
        provider_id: bad_provider.provider_id.clone(),
        provider_instance_id: bad_provider.provider_instance_id.clone(),
        include_diagnostics: true,
        allow_remote_diagnostics: true,
    };
    let status = manager.handle(status_req.clone());
    validate_response_for_request(&status_req, &status).unwrap();
    let Some(McpGatewayResponsePayload::ProviderStatus {
        state: McpGatewayProviderState::ConnectionRetired,
        diagnostics: Some(diag),
    }) = status.payload
    else {
        panic!("expected retired diagnostics: {status:?}");
    };
    assert_eq!(diag.failure_stage.as_deref(), Some("tools_call"));
    assert_eq!(diag.error_code.as_deref(), Some("provider_eof"));
    assert!(!diag.process_alive);
    assert!(!diag.transport_connected);

    // Unrelated remote provider remains completely unaffected.
    let peer_call = manager.handle(McpGatewayRequest::ToolsCall {
        provider_id: ok_provider.provider_id,
        provider_instance_id: ok_provider.provider_instance_id,
        name: "query-docs".to_string(),
        arguments: json!({"libraryId": "/tokio-rs/tokio", "query": "spawn"}),
        expected_schema: query_docs_schema(),
        allow_resource_links: true,
        allow_embedded_resources: true,
    });
    assert!(peer_call.error.is_none(), "{peer_call:?}");
}

#[test]
fn streamable_http_config_reload_rotates_identity_and_retires_old_session() {
    let domain = "reload.context7.test";
    let server = LocalTlsMcpServer::start(domain, HttpMockScenario::StatefulJsonPaginated);
    let _guard = install_test_http_override(TestHttpOverride {
        domain: domain.to_string(),
        resolved_ips: None,
        pinned_loopback: Some(server.addr),
        extra_root_cert_der: Some(server.cert_der.clone()),
    });

    let url = format!("https://{domain}:{}/mcp", server.addr.port());
    let manager = manager_for(vec![http_provider_config(
        "context7",
        &url,
        None,
        BTreeMap::new(),
    )]);
    let first = manager.provider_inventory().pop().unwrap();
    let listed = manager.handle(McpGatewayRequest::ToolsList {
        provider_id: first.provider_id.clone(),
        provider_instance_id: first.provider_instance_id.clone(),
    });
    assert!(listed.error.is_none(), "{listed:?}");

    // Changing URL path replaces provider instance id and sends DELETE on old session.
    let updated_url = format!("https://{domain}:{}/mcp/v2", server.addr.port());
    let summary = manager
        .apply_config_candidate(&McpGatewayConfig {
            request_timeout_secs: 10,
            max_tool_description_bytes: 64 * 1024,
            providers: vec![http_provider_config(
                "context7",
                &updated_url,
                None,
                BTreeMap::new(),
            )],
        })
        .unwrap();
    assert_eq!(summary.replaced, 1);
    assert_eq!(server.delete_count.load(Ordering::SeqCst), 1);

    let second = manager.provider_inventory().pop().unwrap();
    assert_ne!(first.provider_instance_id, second.provider_instance_id);
    let stale = manager.handle(McpGatewayRequest::ToolsList {
        provider_id: first.provider_id,
        provider_instance_id: first.provider_instance_id,
    });
    assert_eq!(stale.error.as_ref().unwrap().code, "stale_provider");
}

#[test]
#[ignore = "live external Context7 network acceptance"]
fn live_context7_stdio_and_streamable_http_acceptance() {
    // 1. Real Context7 STDIO via McpGatewayManager with pinned version & isolated writable npm cache.
    let cache_dir = tempfile::tempdir().unwrap();
    let cache_env_key = "WC_LIVE_C7_NPM_CACHE";
    std::env::set_var(cache_env_key, cache_dir.path());
    let mut env_map = BTreeMap::new();
    for key in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "SYSTEMROOT",
        "COMSPEC",
        "PATHEXT",
    ] {
        if std::env::var_os(key).is_some() {
            env_map.insert(key.to_string(), key.to_string());
        }
    }
    env_map.insert("npm_config_cache".to_string(), cache_env_key.to_string());
    #[cfg(windows)]
    let (executable, args) = (
        r"C:\WINDOWS\system32\cmd.exe".to_string(),
        vec![
            "/d".to_string(),
            "/c".to_string(),
            "npx".to_string(),
            "-y".to_string(),
            "@upstash/context7-mcp@4.9.9".to_string(),
        ],
    );
    #[cfg(not(windows))]
    let (executable, args) = (
        "/usr/bin/env".to_string(),
        vec![
            "npx".to_string(),
            "-y".to_string(),
            "@upstash/context7-mcp@4.9.9".to_string(),
        ],
    );
    let stdio_manager = McpGatewayManager::new(&McpGatewayConfig {
        request_timeout_secs: 60,
        max_tool_description_bytes: 64 * 1024,
        providers: vec![McpGatewayProviderConfig {
            id: "context7-stdio-live".to_string(),
            name: "Context7 STDIO Live".to_string(),
            transport: McpGatewayTransportKind::Stdio,
            executable,
            args,
            cwd: None,
            env_from_env: env_map,
            url: None,
            bearer_token_env: None,
            headers_from_env: BTreeMap::new(),
            timeout_secs: Some(60),
        }],
    });
    let stdio_provider = stdio_manager.provider_inventory().pop().unwrap();
    let listed = stdio_manager.handle(McpGatewayRequest::ToolsList {
        provider_id: stdio_provider.provider_id.clone(),
        provider_instance_id: stdio_provider.provider_instance_id.clone(),
    });
    assert!(
        listed.error.is_none(),
        "live STDIO tools/list failed: {listed:?}"
    );
    let Some(McpGatewayResponsePayload::Tools { tools }) = listed.payload else {
        panic!("expected tools");
    };
    let resolve_tool = tools
        .iter()
        .find(|t| t.name == "resolve-library-id")
        .expect("resolve-library-id");
    let query_tool = tools
        .iter()
        .find(|t| t.name == "query-docs")
        .expect("query-docs");
    let resolved = stdio_manager.handle(McpGatewayRequest::ToolsCall {
        provider_id: stdio_provider.provider_id.clone(),
        provider_instance_id: stdio_provider.provider_instance_id.clone(),
        name: resolve_tool.name.clone(),
        arguments: json!({"libraryName": "tokio", "query": "tokio spawn"}),
        expected_schema: resolve_tool.schema_observation(),
        allow_resource_links: true,
        allow_embedded_resources: true,
    });
    assert!(
        resolved.error.is_none(),
        "live STDIO resolve failed: {resolved:?}"
    );
    let queried = stdio_manager.handle(McpGatewayRequest::ToolsCall {
        provider_id: stdio_provider.provider_id.clone(),
        provider_instance_id: stdio_provider.provider_instance_id.clone(),
        name: query_tool.name.clone(),
        arguments: json!({"libraryId": "/tokio-rs/tokio", "query": "tokio::spawn task"}),
        expected_schema: query_tool.schema_observation(),
        allow_resource_links: true,
        allow_embedded_resources: true,
    });
    assert!(
        queried.error.is_none(),
        "live STDIO query-docs failed: {queried:?}"
    );
    let Some(McpGatewayResponsePayload::ToolResult { result }) = queried.payload else {
        panic!("expected tool result");
    };
    assert!(!result.is_error);
    let doc_len = match &result.content[0] {
        McpGatewayContent::Text { text, .. } => {
            assert!(text.to_ascii_lowercase().contains("spawn"));
            text.len()
        }
        other => panic!("unexpected content: {other:?}"),
    };
    let status = stdio_manager.handle(McpGatewayRequest::ProviderStatus {
        provider_id: stdio_provider.provider_id,
        provider_instance_id: stdio_provider.provider_instance_id,
        include_diagnostics: true,
        allow_remote_diagnostics: true,
    });
    eprintln!("LIVE_CONTEXT7_STDIO_OK=true doc_len={doc_len} status={status:?}");
    stdio_manager.shutdown();
    std::env::remove_var(cache_env_key);

    // 2. Real Context7 Streamable HTTP via McpGatewayManager against https://mcp.context7.com/mcp.
    // On hosts whose DNS returns RFC 2544 TUN fake-IPs (198.18.0.0/15), our SSRF policy must
    // fail closed with provider_endpoint_blocked. On public-DNS hosts, it completes full MCP flow.
    let http_manager = manager_for(vec![http_provider_config(
        "context7-http-live",
        "https://mcp.context7.com/mcp",
        None,
        BTreeMap::new(),
    )]);
    let http_provider = http_manager.provider_inventory().pop().unwrap();
    let http_listed = http_manager.handle(McpGatewayRequest::ToolsList {
        provider_id: http_provider.provider_id.clone(),
        provider_instance_id: http_provider.provider_instance_id.clone(),
    });
    if let Some(error) = &http_listed.error {
        eprintln!(
            "LIVE_CONTEXT7_HTTP_BLOCKED_OR_ERROR code={} dispatch={:?}",
            error.code, http_listed.dispatch_state
        );
        assert_eq!(error.code, "provider_endpoint_blocked");
        assert_eq!(
            http_listed.dispatch_state,
            McpGatewayDispatchState::NotStarted
        );
    } else {
        let Some(McpGatewayResponsePayload::Tools { tools }) = http_listed.payload else {
            panic!("expected tools");
        };
        let query_tool = tools
            .iter()
            .find(|t| t.name == "query-docs")
            .expect("query-docs");
        let queried = http_manager.handle(McpGatewayRequest::ToolsCall {
            provider_id: http_provider.provider_id.clone(),
            provider_instance_id: http_provider.provider_instance_id.clone(),
            name: query_tool.name.clone(),
            arguments: json!({"libraryId": "/tokio-rs/tokio", "query": "tokio::spawn task"}),
            expected_schema: query_tool.schema_observation(),
            allow_resource_links: true,
            allow_embedded_resources: true,
        });
        assert!(
            queried.error.is_none(),
            "live HTTP query-docs failed: {queried:?}"
        );
        eprintln!("LIVE_CONTEXT7_HTTP_OK=true tools={}", tools.len());
    }
    http_manager.shutdown();
}

#[test]
fn ipv6_public_allowlist_blocks_siit_ipv4_compatible_srv6_and_unallocated_ranges() {
    for blocked in [
        "::ffff:0:127.0.0.1",
        "::ffff:0:10.0.0.1",
        "::ffff:0:169.254.169.254",
        "::1.1.1.1",
        "::127.0.0.1",
        "5f00::1",
        "fe00::1",
        "1000::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "64:ff9b::1.1.1.1",
        "2001:db8::1",
        "2001:0::1",
        "2002:c000:0201::1",
        "3fff::1",
        "::ffff:127.0.0.1",
        "::ffff:198.18.0.237",
    ] {
        let ip: Ipv6Addr = blocked.parse().unwrap();
        assert!(
            !ipv6_is_public(ip),
            "non-public IPv6 address must be blocked: {blocked}"
        );
    }
    for allowed in [
        "2606:4700:4700::1111",
        "2001:4860:4860::8888",
        "::ffff:1.1.1.1",
    ] {
        let ip: Ipv6Addr = allowed.parse().unwrap();
        assert!(
            ipv6_is_public(ip),
            "public IPv6 address should be allowed: {allowed}"
        );
    }
}

#[test]
fn streamable_http_shutdown_and_reload_inside_tokio_runtime_do_not_panic_and_send_delete() {
    let domain = "tokio-teardown.context7.test";
    let server = LocalTlsMcpServer::start(domain, HttpMockScenario::StatefulJsonPaginated);
    let _guard = install_test_http_override(TestHttpOverride {
        domain: domain.to_string(),
        resolved_ips: None,
        pinned_loopback: Some(server.addr),
        extra_root_cert_der: Some(server.cert_der.clone()),
    });

    let url = format!("https://{domain}:{}/mcp", server.addr.port());
    let manager = manager_for(vec![
        http_provider_config("http-reload", &url, None, BTreeMap::new()),
        http_provider_config("http-shutdown", &url, None, BTreeMap::new()),
    ]);
    let providers = manager.provider_inventory();
    assert_eq!(providers.len(), 2);
    for provider in &providers {
        let listed = manager.handle(McpGatewayRequest::ToolsList {
            provider_id: provider.provider_id.clone(),
            provider_instance_id: provider.provider_instance_id.clone(),
        });
        assert!(listed.error.is_none(), "{listed:?}");
    }

    // Mirror `listeners.rs` (`rt.block_on`) and `websocket.rs` async shutdown/reload
    // contexts where dropping an owned Tokio Runtime or calling nested `block_on`
    // directly would panic.
    let outer_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    outer_rt.block_on(async {
        manager
            .apply_config_candidate(&McpGatewayConfig {
                request_timeout_secs: 10,
                max_tool_description_bytes: 64 * 1024,
                providers: vec![http_provider_config(
                    "http-shutdown",
                    &url,
                    None,
                    BTreeMap::new(),
                )],
            })
            .expect("HTTP config reload inside Tokio runtime must succeed");
        manager.shutdown();
    });
    assert!(
        server.delete_count.load(Ordering::SeqCst) >= 2,
        "both reloaded and shut-down HTTP sessions must deliver best-effort DELETE without panicking"
    );
}
