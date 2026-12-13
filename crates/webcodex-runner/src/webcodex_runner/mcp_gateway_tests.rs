use super::*;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use tempfile::TempDir;
use webcodex_core::mcp_gateway::{
    McpGatewayContent, McpGatewayResponsePayload, McpGatewaySchemaObservation,
    MCP_GATEWAY_DEFAULT_DESCRIPTION_BYTES, MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES,
    MCP_GATEWAY_MAX_IMAGE_BYTES, MCP_GATEWAY_MAX_MESSAGE_BYTES,
    MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES, MCP_GATEWAY_MAX_RESULT_BYTES,
};

static FAKE_SERVER: OnceLock<Mutex<Weak<FakeBinary>>> = OnceLock::new();
const TEST_PARALLEL_TIMEOUT_FLOOR_SECS: u64 = 10;
const TEST_INTENTIONAL_TIMEOUT_SECS: u64 = 5;

struct FakeBinary {
    _temp: TempDir,
    path: PathBuf,
}

fn fake_binary() -> Arc<FakeBinary> {
    let cache = FAKE_SERVER.get_or_init(|| Mutex::new(Weak::new()));
    let mut cached = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(binary) = cached.upgrade() {
        return binary;
    }
    let temp = crate::tests::executable_tempdir();
    let output = temp.path().join(format!(
        "webcodex-mcp-bridge-fake{}",
        env::consts::EXE_SUFFIX
    ));
    let source =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/webcodex_runner/fake_mcp_gateway.rs");
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let result = Command::new(rustc)
        .arg("--edition=2021")
        .arg("--crate-name=webcodex_mcp_gateway_fake")
        .arg(source)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let binary = Arc::new(FakeBinary {
        _temp: temp,
        path: output,
    });
    *cached = Arc::downgrade(&binary);
    binary
}

struct Fixture {
    manager: McpGatewayManager,
    marker: PathBuf,
    _fake: Arc<FakeBinary>,
    _temp: TempDir,
}

impl Fixture {
    fn new(scenario: &str, timeout_secs: u64) -> Self {
        // Windows CI can spawn many fake providers in parallel. Keep ordinary
        // fixture deadlines above that startup jitter; timing-specific tests use
        // with_provider_timeout directly to preserve a deliberately short bound.
        Self::with_provider_timeout(
            scenario,
            timeout_secs.max(TEST_PARALLEL_TIMEOUT_FLOOR_SECS),
            None,
        )
    }

    fn with_provider_timeout(
        scenario: &str,
        default_timeout_secs: u64,
        provider_timeout_secs: Option<u64>,
    ) -> Self {
        Self::with_execution_context(
            scenario,
            default_timeout_secs,
            provider_timeout_secs,
            None,
            BTreeMap::new(),
        )
    }

    fn with_execution_context(
        scenario: &str,
        default_timeout_secs: u64,
        provider_timeout_secs: Option<u64>,
        cwd: Option<String>,
        env_from_env: BTreeMap<String, String>,
    ) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("marker.log");
        let fake = fake_binary();
        let mut args = if scenario == "github_stdio" {
            vec![
                "stdio".to_string(),
                "--read-only".to_string(),
                marker.to_string_lossy().to_string(),
            ]
        } else {
            vec![scenario.to_string(), marker.to_string_lossy().to_string()]
        };
        if scenario == "oversized_message" {
            args.push((MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES + 1).to_string());
        }
        if scenario == "stderr_redaction" {
            args.push("fixture-secret-token".to_string());
        }
        if let Some(cwd) = cwd.as_ref() {
            args.push(cwd.clone());
        }
        let manager = McpGatewayManager::new(&McpGatewayConfig {
            request_timeout_secs: default_timeout_secs,
            max_tool_description_bytes: 64 * 1024,
            providers: vec![McpGatewayProviderConfig {
                id: "fake".to_string(),
                name: "Fake provider".to_string(),
                transport: McpGatewayTransportKind::Stdio,
                executable: fake.path.to_string_lossy().to_string(),
                args,
                cwd,
                env_from_env,
                url: None,
                bearer_token_env: None,
                headers_from_env: BTreeMap::new(),
                timeout_secs: provider_timeout_secs,
            }],
        });
        Self {
            manager,
            marker,
            _fake: fake,
            _temp: temp,
        }
    }

    fn provider(&self) -> McpGatewayProvider {
        self.manager
            .provider_inventory()
            .into_iter()
            .next()
            .unwrap()
    }

    fn status(&self, provider: &McpGatewayProvider) -> McpGatewayResponse {
        self.manager.handle(McpGatewayRequest::ProviderStatus {
            provider_id: provider.provider_id.clone(),
            provider_instance_id: provider.provider_instance_id.clone(),
            include_diagnostics: true,
            allow_remote_diagnostics: false,
        })
    }

    fn list(&self, provider: &McpGatewayProvider) -> McpGatewayResponse {
        self.manager.handle(McpGatewayRequest::ToolsList {
            provider_id: provider.provider_id.clone(),
            provider_instance_id: provider.provider_instance_id.clone(),
        })
    }

    fn call(&self, provider: &McpGatewayProvider) -> McpGatewayResponse {
        self.call_with_resource_links(provider, true)
    }

    fn call_with_resource_links(
        &self,
        provider: &McpGatewayProvider,
        allow_resource_links: bool,
    ) -> McpGatewayResponse {
        self.call_with_capabilities(provider, allow_resource_links, true)
    }

    fn call_with_embedded_resources(
        &self,
        provider: &McpGatewayProvider,
        allow_embedded_resources: bool,
    ) -> McpGatewayResponse {
        self.call_with_capabilities(provider, true, allow_embedded_resources)
    }

    fn call_with_capabilities(
        &self,
        provider: &McpGatewayProvider,
        allow_resource_links: bool,
        allow_embedded_resources: bool,
    ) -> McpGatewayResponse {
        self.manager.handle(McpGatewayRequest::ToolsCall {
            provider_id: provider.provider_id.clone(),
            provider_instance_id: provider.provider_instance_id.clone(),
            name: "echo".to_string(),
            arguments: json!({"value": "hello"}),
            expected_schema: McpGatewaySchemaObservation {
                input_schema: json!({
                    "type": "object",
                    "properties": {"value": {"type": "string"}}
                }),
                output_schema: None,
                annotations: None,
            },
            allow_resource_links,
            allow_embedded_resources,
        })
    }

    fn marker_count(&self, value: &str) -> usize {
        fs::read_to_string(&self.marker)
            .unwrap_or_default()
            .lines()
            .filter(|line| *line == value)
            .count()
    }
}

// RMCP owns JSON-RPC request IDs and correlation; avoid coupling Gateway tests
// to the SDK internal ID allocator. Recovery/no-replay behavior is covered by
// crash_is_outcome_unknown_but_later_request_reconnects_without_replay.

fn provider_state(response: McpGatewayResponse) -> McpGatewayProviderState {
    let Some(McpGatewayResponsePayload::ProviderStatus { state, .. }) = response.payload else {
        panic!("provider status payload missing: {:?}", response.error);
    };
    state
}

#[test]
fn concurrent_provider_call_waits_for_existing_connection() {
    let fixture = Fixture::new("normal", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let entry = {
        let state = fixture.manager.state.read().unwrap();
        Arc::clone(state.providers.get("fake").unwrap())
    };
    let occupied = entry.session.lock().unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (result_tx, result_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            started_tx.send(()).unwrap();
            result_tx.send(fixture.call(&provider)).unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        let early = result_rx.recv_timeout(Duration::from_millis(50));
        drop(occupied);
        assert!(
            matches!(early, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
            "overlapping call must wait, got {early:?}"
        );
        let completed = result_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(completed.error.is_none(), "{completed:?}");
        assert_eq!(completed.dispatch_state, McpGatewayDispatchState::Completed);
    });
    assert_eq!(fixture.marker_count("call"), 1);
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn provider_admission_timeout_preserves_connection_and_does_not_dispatch() {
    let fixture = Fixture::new("normal", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let entry = {
        let state = fixture.manager.state.read().unwrap();
        Arc::clone(state.providers.get("fake").unwrap())
    };
    let occupied = entry.session.lock().unwrap();
    std::thread::scope(|scope| {
        let result = scope
            .spawn(|| {
                entry.with_connection(
                    Duration::from_millis(35),
                    || Ok(()),
                    |_, _| -> Result<(), ProviderFailure> { panic!("must not dispatch") },
                )
            })
            .join()
            .unwrap();
        let error = result.unwrap_err();
        assert_eq!(error.code, "provider_busy");
        assert_eq!(error.dispatch_state, McpGatewayDispatchState::NotStarted);
        assert!(!error.fatal);
        let response = provider_failure_response(error);
        assert_eq!(response.error.unwrap().code, "provider_busy");
    });
    assert!(occupied.is_some());
    drop(occupied);
    assert_eq!(fixture.marker_count("call"), 0);
    assert!(fixture.call(&provider).error.is_none());
    assert_eq!(fixture.marker_count("call"), 1);
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn queued_provider_call_does_not_dispatch_after_replacement_or_stop() {
    for replace in [true, false] {
        let fixture = Fixture::new("normal", 2);
        let provider = fixture.provider();
        assert!(fixture.list(&provider).error.is_none());
        let entry = {
            let state = fixture.manager.state.read().unwrap();
            Arc::clone(state.providers.get("fake").unwrap())
        };
        let occupied = entry.session.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| tx.send(fixture.call(&provider)).unwrap());
            assert!(matches!(
                rx.recv_timeout(Duration::from_millis(50)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ));
            if replace {
                fixture
                    .manager
                    .apply_config_candidate(&replacement_config(
                        &fixture,
                        "fake",
                        "Replacement",
                        "normal",
                        2,
                    ))
                    .unwrap();
            } else {
                fixture.manager.stopping.store(true, Ordering::SeqCst);
            }
            let response = rx.recv_timeout(Duration::from_secs(1)).unwrap();
            assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
            assert_eq!(
                response.error.unwrap().code,
                if replace {
                    "stale_provider"
                } else {
                    "runner_stopping"
                }
            );
            drop(occupied);
        });
        assert_eq!(fixture.marker_count("call"), 0);
        assert_eq!(fixture.marker_count("start"), 1);
    }
}

#[test]
fn provider_effect_is_fenced_when_replaced_or_stopped_during_schema_preflight() {
    for replace in [true, false] {
        let fixture = Fixture::new("slow_second_list", 2);
        let provider = fixture.provider();
        assert!(fixture.list(&provider).error.is_none());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| tx.send(fixture.call(&provider)).unwrap());
            let deadline = Instant::now() + Duration::from_secs(2);
            while fixture.marker_count("preflight-wait") == 0 {
                assert!(
                    Instant::now() < deadline,
                    "provider call never entered schema preflight"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            if replace {
                fixture
                    .manager
                    .apply_config_candidate(&replacement_config(
                        &fixture,
                        "fake",
                        "Replacement",
                        "normal",
                        2,
                    ))
                    .unwrap();
            } else {
                fixture.manager.stopping.store(true, Ordering::SeqCst);
            }
            let response = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
            assert_eq!(
                response.error.unwrap().code,
                if replace {
                    "stale_provider"
                } else {
                    "runner_stopping"
                }
            );
        });
        assert_eq!(fixture.marker_count("call"), 0);
        assert_eq!(fixture.marker_count("start"), 1);
    }
}

#[test]
fn provider_status_is_passive_and_tracks_connection_lifecycle() {
    let fixture = Fixture::new("crash", 2);
    let provider = fixture.provider();

    assert_eq!(
        provider_state(fixture.status(&provider)),
        McpGatewayProviderState::NeverStarted
    );
    assert_eq!(fixture.marker_count("start"), 0);

    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(
        provider_state(fixture.status(&provider)),
        McpGatewayProviderState::Healthy
    );
    assert_eq!(fixture.marker_count("start"), 1);

    let failed = fixture.call(&provider);
    assert_eq!(
        failed.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(
        provider_state(fixture.status(&provider)),
        McpGatewayProviderState::ConnectionRetired
    );
    assert_eq!(fixture.marker_count("start"), 1);

    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(
        provider_state(fixture.status(&provider)),
        McpGatewayProviderState::Healthy
    );
    assert_eq!(fixture.marker_count("start"), 2);
}

#[test]
fn provider_status_reports_busy_without_waiting_or_starting_work() {
    let fixture = Fixture::new("normal", 2);
    let provider = fixture.provider();
    let entry = {
        let state = fixture.manager.state.read().unwrap();
        Arc::clone(state.providers.get("fake").unwrap())
    };
    let _guard = entry.session.lock().unwrap();

    assert_eq!(
        provider_state(fixture.status(&provider)),
        McpGatewayProviderState::Busy
    );
    assert_eq!(fixture.marker_count("start"), 0);
}

fn replacement_config(
    fixture: &Fixture,
    id: &str,
    name: &str,
    scenario: &str,
    request_timeout_secs: u64,
) -> McpGatewayConfig {
    McpGatewayConfig {
        request_timeout_secs,
        max_tool_description_bytes: 64 * 1024,
        providers: vec![McpGatewayProviderConfig {
            id: id.to_string(),
            name: name.to_string(),
            transport: McpGatewayTransportKind::Stdio,
            executable: fixture._fake.path.to_string_lossy().into_owned(),
            args: vec![
                scenario.to_string(),
                fixture.marker.to_string_lossy().into_owned(),
            ],
            cwd: None,
            env_from_env: BTreeMap::new(),
            url: None,
            bearer_token_env: None,
            headers_from_env: BTreeMap::new(),
            timeout_secs: None,
        }],
    }
}

#[test]
fn config_candidate_preserves_unchanged_provider_identity_and_connection() {
    let fixture = Fixture::new("normal", 2);
    let before = fixture.provider();
    assert!(fixture.list(&before).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);

    let summary = fixture
        .manager
        .apply_config_candidate(&replacement_config(
            &fixture,
            "fake",
            "Fake provider",
            "normal",
            17,
        ))
        .unwrap();
    assert_eq!(
        summary,
        McpGatewayReloadSummary {
            preserved: 1,
            replaced: 0,
            added: 0,
            removed: 0,
        }
    );
    let after = fixture.provider();
    assert_eq!(after.provider_instance_id, before.provider_instance_id);
    assert!(fixture.list(&before).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn config_candidate_replaces_changed_provider_without_retargeting_old_identity() {
    let fixture = Fixture::new("normal", 2);
    let before = fixture.provider();
    assert!(fixture.list(&before).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);

    let summary = fixture
        .manager
        .apply_config_candidate(&replacement_config(
            &fixture,
            "fake",
            "Renamed provider",
            "normal",
            10,
        ))
        .unwrap();
    assert_eq!(summary.replaced, 1);
    let after = fixture.provider();
    assert_ne!(after.provider_instance_id, before.provider_instance_id);
    let stale = fixture.list(&before);
    assert_eq!(stale.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(stale.error.as_ref().unwrap().code, "stale_provider");
    assert_eq!(
        provider_state(fixture.status(&after)),
        McpGatewayProviderState::NeverStarted
    );
    assert_eq!(fixture.marker_count("start"), 1);
    assert!(fixture.list(&after).error.is_none());
    assert_eq!(fixture.marker_count("start"), 2);
}

#[test]
fn config_candidate_does_not_wait_for_busy_retired_provider() {
    let fixture = Fixture::new("normal", 2);
    let before = fixture.provider();
    let entry = {
        let state = fixture.manager.state.read().unwrap();
        Arc::clone(state.providers.get("fake").unwrap())
    };
    let _guard = entry.session.lock().unwrap();

    let summary = fixture
        .manager
        .apply_config_candidate(&replacement_config(
            &fixture,
            "fake",
            "Changed while busy",
            "normal",
            10,
        ))
        .unwrap();
    assert_eq!(summary.replaced, 1);
    let after = fixture.provider();
    assert_ne!(after.provider_instance_id, before.provider_instance_id);
    assert_eq!(
        provider_state(fixture.status(&after)),
        McpGatewayProviderState::NeverStarted
    );
}

#[test]
fn config_candidate_adds_and_removes_provider_identities_atomically() {
    let fixture = Fixture::new("normal", 2);
    let before = fixture.provider();
    let summary = fixture
        .manager
        .apply_config_candidate(&replacement_config(
            &fixture,
            "replacement",
            "Replacement",
            "normal",
            10,
        ))
        .unwrap();
    assert_eq!(summary.added, 1);
    assert_eq!(summary.removed, 1);
    let inventory = fixture.manager.provider_inventory();
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].provider_id, "replacement");
    let stale = fixture.status(&before);
    assert_eq!(stale.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(stale.error.as_ref().unwrap().code, "stale_provider");
}

#[test]
fn persistent_provider_initializes_once_and_serves_repeated_calls() {
    let fixture = Fixture::new("normal", 5);
    let provider = fixture.provider();
    let listed = fixture.list(&provider);
    let Some(McpGatewayResponsePayload::Tools { tools }) = listed.payload else {
        panic!("tools payload missing: {:?}", listed.error);
    };
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "echo");

    for expected in ["call-1", "call-2"] {
        let response = fixture.call(&provider);
        let Some(McpGatewayResponsePayload::ToolResult { result }) = response.payload else {
            panic!("call payload missing: {:?}", response.error);
        };
        assert_eq!(
            result.content,
            vec![McpGatewayContent::Text {
                text: expected.to_string()
            }]
        );
    }
    assert_eq!(fixture.marker_count("start"), 1);
    assert_eq!(fixture.marker_count("initialize"), 1);
    assert_eq!(fixture.marker_count("initialized"), 1);
    assert_eq!(fixture.marker_count("call"), 2);
}

#[test]
fn tool_catalog_node_budget_is_applied_per_tool() {
    let fixture = Fixture::new("wide_catalog", 3);
    let provider = fixture.provider();
    let response = fixture.list(&provider);
    let Some(McpGatewayResponsePayload::Tools { tools }) = response.payload else {
        panic!("bounded catalog missing: {:?}", response.error);
    };
    assert_eq!(tools.len(), 3);
    // Each entry is bounded, but the complete catalog exceeds 4096 JSON nodes.
    assert_eq!(
        tools[1].input_schema["properties"]["choice"]["enum"]
            .as_array()
            .unwrap()
            .len(),
        2100
    );
    assert_eq!(
        tools[2].input_schema["properties"]["choice"]["enum"]
            .as_array()
            .unwrap()
            .len(),
        2100
    );
    assert!(fixture.call(&provider).error.is_none());
    assert_eq!(fixture.marker_count("call"), 1);
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn tool_catalog_keeps_per_tool_nodes_total_bytes_and_envelope_depth_limits() {
    for scenario in ["tool_node_overflow", "catalog_byte_overflow"] {
        let fixture = Fixture::new(scenario, 3);
        let response = fixture.list(&fixture.provider());
        assert_eq!(
            response.dispatch_state,
            McpGatewayDispatchState::Completed,
            "{scenario}"
        );
        assert_eq!(
            response.error.as_ref().map(|error| error.code.as_str()),
            Some("invalid_provider_tools"),
            "{scenario}"
        );
        assert_eq!(fixture.marker_count("call"), 0);
    }
}

#[test]
fn large_tool_result_crosses_local_mcp_bridge_below_result_and_message_bounds() {
    assert_eq!(MCP_GATEWAY_MAX_RESULT_BYTES, 512 * 1024);
    assert_eq!(MCP_GATEWAY_MAX_MESSAGE_BYTES, 1024 * 1024);

    let fixture = Fixture::new("large_result", 3);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    let Some(McpGatewayResponsePayload::ToolResult { result }) = response.payload else {
        panic!("large tool result missing: {:?}", response.error);
    };
    let [McpGatewayContent::Text { text }] = result.content.as_slice() else {
        panic!("unexpected large result content");
    };
    assert_eq!(text.len(), 192 * 1024);
    assert_eq!(
        result.structured_content.as_ref().unwrap()["payload"]
            .as_str()
            .unwrap()
            .len(),
        192 * 1024
    );
    assert!(fixture.list(&provider).error.is_none());
}

#[test]
fn resource_link_result_succeeds_with_standard_wire_fields() {
    let fixture = Fixture::new("resource_link_result", 3);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    let Some(McpGatewayResponsePayload::ToolResult { result }) = response.payload else {
        panic!("resource link tool result missing: {:?}", response.error);
    };
    assert_eq!(
        serde_json::to_value(&result).unwrap(),
        json!({
            "content": [{"type": "resource_link", "uri": "file:///tmp/x", "name": "x"}],
            "isError": false
        })
    );
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::Completed);
    assert_eq!(fixture.marker_count("call"), 1);
}

#[test]
fn old_server_request_never_returns_resource_link_variant_after_dispatch() {
    let fixture = Fixture::new("resource_link_result", 3);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call_with_resource_links(&provider, false);
    assert_eq!(
        response.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(
        response.error.as_ref().map(|error| error.code.as_str()),
        Some("unsupported_provider_content")
    );
    assert_eq!(fixture.marker_count("call"), 1);
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn image_only_result_succeeds_with_standard_wire_fields() {
    let fixture = Fixture::new("image_result", 3);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    let Some(McpGatewayResponsePayload::ToolResult { result }) = response.payload else {
        panic!("image tool result missing: {:?}", response.error);
    };
    assert_eq!(
        result.content,
        vec![McpGatewayContent::Image {
            data: "iVBORw0KGgo=".to_string(),
            mime_type: "image/png".to_string(),
        }]
    );
    assert!(!result.is_error);
}

#[test]
fn image_result_crosses_expanded_provider_wire_bound_and_reuses_connection() {
    assert_eq!(MCP_GATEWAY_MAX_IMAGE_BYTES, 4 * 1024 * 1024);
    assert_eq!(MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES, 5_592_408);
    assert!(MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES > MCP_GATEWAY_MAX_MESSAGE_BYTES);
    assert!(
        MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES
            < webcodex_core::runner_protocol::RUNNER_ENVELOPE_MAX_BYTES
    );

    let fixture = Fixture::new("max_image_result", 3);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    let Some(McpGatewayResponsePayload::ToolResult { result }) = response.payload else {
        panic!("image tool result missing: {:?}", response.error);
    };
    let [McpGatewayContent::Image { data, mime_type }] = result.content.as_slice() else {
        panic!("unexpected image result content");
    };
    assert_eq!(data.len(), MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES);
    assert_eq!(mime_type, "image/png");
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);
    assert_eq!(fixture.marker_count("initialize"), 1);
    assert_eq!(fixture.marker_count("call"), 1);
}

#[test]
fn mixed_text_image_resource_link_result_preserves_order_and_metadata() {
    let fixture = Fixture::new("mixed_content_result", 3);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    let Some(McpGatewayResponsePayload::ToolResult { result }) = response.payload else {
        panic!("mixed tool result missing: {:?}", response.error);
    };
    assert_eq!(
        result.content,
        vec![
            McpGatewayContent::Text {
                text: "before".to_string(),
            },
            McpGatewayContent::Image {
                data: "iVBORw0KGgo=".to_string(),
                mime_type: "image/png".to_string(),
            },
            serde_json::from_value(json!({
                "type": "resource_link",
                "uri": "blockbench://project/model.bbmodel",
                "name": "model.bbmodel",
                "title": "Model",
                "description": "Current project",
                "mimeType": "application/json",
                "size": 1024,
                "annotations": {"audience": ["user"], "priority": 0.5},
                "icons": [{"src": "https://example.com/icon.png", "mimeType": "image/png"}],
                "_meta": {"providerExtension": true}
            }))
            .unwrap(),
            McpGatewayContent::Text {
                text: "after".to_string(),
            },
        ]
    );
    assert_eq!(result.structured_content.unwrap()["kind"], "mixed");
    assert!(!result.is_error);
}

#[test]
fn malformed_and_oversized_resource_links_fail_without_hidden_retry() {
    for scenario in [
        "missing_resource_link_uri",
        "invalid_resource_link_metadata",
        "oversized_resource_link",
    ] {
        let fixture = Fixture::new(scenario, 3);
        let provider = fixture.provider();
        assert!(fixture.list(&provider).error.is_none());
        let response = fixture.call(&provider);
        assert_eq!(
            response.dispatch_state,
            McpGatewayDispatchState::OutcomeUnknown,
            "{scenario}"
        );
        assert_eq!(
            response.error.as_ref().map(|error| error.code.as_str()),
            Some("invalid_provider_result"),
            "{scenario}"
        );
        assert_eq!(fixture.marker_count("call"), 1, "{scenario}");
        assert!(fixture.list(&provider).error.is_none(), "{scenario}");
        assert_eq!(fixture.marker_count("start"), 1, "{scenario}");
    }
}

#[test]
fn image_result_preserves_provider_is_error_semantics() {
    let fixture = Fixture::new("image_error_result", 3);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    let Some(McpGatewayResponsePayload::ToolResult { result }) = response.payload else {
        panic!("image error result missing: {:?}", response.error);
    };
    assert!(result.is_error);
    assert_eq!(
        result.structured_content.as_ref().unwrap()["code"],
        "IMAGE_ERROR"
    );
    assert_eq!(
        result.content,
        vec![McpGatewayContent::Image {
            data: "/9j/".to_string(),
            mime_type: "image/jpeg".to_string(),
        }]
    );
}

#[test]
fn malformed_and_oversized_images_fail_as_invalid_results_without_hidden_retry() {
    for scenario in [
        "invalid_image_base64",
        "missing_image_data",
        "missing_image_mime",
        "invalid_image_mime",
        "mismatched_image_mime",
        "oversized_image",
    ] {
        let fixture = Fixture::new(scenario, 3);
        let provider = fixture.provider();
        assert!(fixture.list(&provider).error.is_none());
        let response = fixture.call(&provider);
        assert_eq!(
            response.dispatch_state,
            McpGatewayDispatchState::OutcomeUnknown,
            "{scenario}"
        );
        assert_eq!(
            response.error.as_ref().map(|error| error.code.as_str()),
            Some("invalid_provider_result"),
            "{scenario}"
        );
        assert_eq!(fixture.marker_count("call"), 1, "{scenario}");
        assert!(fixture.list(&provider).error.is_none(), "{scenario}");
        assert_eq!(fixture.marker_count("start"), 1, "{scenario}");
    }
}

#[test]
fn schema_change_blocks_effectful_call_without_retiring_provider() {
    let fixture = Fixture::new("schema_change", 3);
    let provider = fixture.provider();
    let described = fixture.list(&provider);
    assert!(matches!(
        described.payload,
        Some(McpGatewayResponsePayload::Tools { .. })
    ));

    let response = fixture.call(&provider);
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(
        response.error.as_ref().map(|error| error.code.as_str()),
        Some("provider_schema_changed")
    );
    assert_eq!(fixture.marker_count("call"), 0);

    let listed_again = fixture.list(&provider);
    assert!(matches!(
        listed_again.payload,
        Some(McpGatewayResponsePayload::Tools { .. })
    ));
}

#[test]
fn tools_call_sends_only_gateway_owned_name_and_arguments() {
    let fixture = Fixture::new("meta_forbidden", 2);
    let provider = fixture.provider();
    let response = fixture.call(&provider);
    assert!(
        matches!(
            response.payload,
            Some(McpGatewayResponsePayload::ToolResult { .. })
        ),
        "{response:?}"
    );
    assert_eq!(fixture.marker_count("call"), 1);
}

#[test]
fn github_mcp_stdio_subcommand_and_read_only_flag_are_forwarded() {
    let fixture = Fixture::new("github_stdio", TEST_PARALLEL_TIMEOUT_FLOOR_SECS);
    let response = fixture.list(&fixture.provider());
    assert!(response.error.is_none(), "{:?}", response.error);
    assert_eq!(fixture.marker_count("github-stdio-read-only-args-ok"), 1);
}

#[test]
fn provider_execution_context_is_explicit_cleared_and_private() {
    crate::tests::IsolatedEnv::new()
        .set(
            "GITHUB_PERSONAL_ACCESS_TOKEN",
            "github-provider-secret-value",
        )
        .set("WEBCODEX_MCP_MAPPED_SOURCE", "mapped-provider-secret-value")
        .set("WEBCODEX_MCP_UNLISTED", "must-not-reach-provider")
        .run("inherited", || {
            let cwd = tempfile::tempdir().unwrap();
            let fixture = Fixture::with_execution_context(
                "execution_context",
                TEST_PARALLEL_TIMEOUT_FLOOR_SECS,
                None,
                Some(cwd.path().to_string_lossy().into_owned()),
                BTreeMap::from([
                    (
                        "GITHUB_PERSONAL_ACCESS_TOKEN".to_string(),
                        "GITHUB_PERSONAL_ACCESS_TOKEN".to_string(),
                    ),
                    (
                        "WEBCODEX_MCP_MAPPED_CHILD".to_string(),
                        "WEBCODEX_MCP_MAPPED_SOURCE".to_string(),
                    ),
                ]),
            );
            let provider = fixture.provider();
            let inventory = serde_json::to_string(&fixture.manager.provider_inventory()).unwrap();
            assert!(!inventory.contains("github-provider-secret-value"));
            assert!(!inventory.contains("mapped-provider-secret-value"));

            let response = fixture.list(&provider);
            assert!(response.error.is_none(), "{:?}", response.error);
            for marker in [
                "github-env-ok",
                "mapped-env-ok",
                "unlisted-env-cleared",
                "path-cleared",
                "cwd-ok",
            ] {
                assert_eq!(fixture.marker_count(marker), 1, "missing marker {marker}");
            }
            #[cfg(windows)]
            assert_eq!(
                fixture.marker_count("systemroot-bootstrap-ok"),
                1,
                "Windows MCP providers need the minimal SYSTEMROOT bootstrap after env_clear()"
            );
            let encoded = serde_json::to_string(&response).unwrap();
            assert!(!encoded.contains("github-provider-secret-value"));
            assert!(!encoded.contains("mapped-provider-secret-value"));
            assert!(!encoded.contains("must-not-reach-provider"));
        });
}
#[test]
fn missing_github_pat_source_fails_before_provider_spawn() {
    crate::tests::IsolatedEnv::new()
        .remove("WEBCODEX_MCP_TEST_MISSING_SOURCE")
        .run("inherited", || {
            let fixture = Fixture::with_execution_context(
                "normal",
                2,
                None,
                None,
                BTreeMap::from([(
                    "GITHUB_PERSONAL_ACCESS_TOKEN".to_string(),
                    "WEBCODEX_MCP_TEST_MISSING_SOURCE".to_string(),
                )]),
            );
            let response = fixture.list(&fixture.provider());
            assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
            assert_eq!(
                response.error.as_ref().unwrap().code,
                "provider_env_missing"
            );
            assert_eq!(fixture.marker_count("start"), 0);
        });
}
#[test]
fn sensitive_runner_env_mapping_is_blocked_before_provider_spawn() {
    let fixture = Fixture::with_execution_context(
        "normal",
        2,
        None,
        None,
        BTreeMap::from([(
            "PROVIDER_CREDENTIAL".to_string(),
            "WEBCODEX_AGENT_TOKEN".to_string(),
        )]),
    );
    let response = fixture.list(&fixture.provider());
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(
        response.error.as_ref().unwrap().code,
        "provider_env_forbidden"
    );
    assert_eq!(fixture.marker_count("start"), 0);
    assert!(!serde_json::to_string(&response)
        .unwrap()
        .contains("WEBCODEX_AGENT_TOKEN"));
}

#[test]
fn unavailable_provider_cwd_fails_before_provider_spawn() {
    let cwd_parent = tempfile::tempdir().unwrap();
    let missing = cwd_parent.path().join("missing-provider-cwd");
    let fixture = Fixture::with_execution_context(
        "normal",
        2,
        None,
        Some(missing.to_string_lossy().into_owned()),
        BTreeMap::new(),
    );
    let response = fixture.list(&fixture.provider());
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(
        response.error.as_ref().unwrap().code,
        "provider_cwd_unavailable"
    );
    assert_eq!(fixture.marker_count("start"), 0);
}

#[test]
fn provider_notifications_are_consumed_without_retiring_the_session() {
    let fixture = Fixture::new("notifications", 2);
    let provider = fixture.provider();

    let listed = fixture.list(&provider);
    assert!(listed.error.is_none(), "{:?}", listed.error);
    // Let the post-response logging notification reach the bounded reader queue
    // so the next operation exercises the pre-dispatch drain path as well.
    std::thread::sleep(Duration::from_millis(25));

    let called = fixture.call(&provider);
    let Some(McpGatewayResponsePayload::ToolResult { result }) = called.payload else {
        panic!("call payload missing: {:?}", called.error);
    };
    assert_eq!(
        result.content,
        vec![McpGatewayContent::Text {
            text: "call-1".to_string()
        }]
    );
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);
    assert_eq!(fixture.marker_count("initialize"), 1);
}

fn checked_diagnostics(
    fixture: &Fixture,
    provider: &McpGatewayProvider,
) -> (McpGatewayProviderState, McpGatewayProviderDiagnostics) {
    let response = fixture.status(provider);
    webcodex_core::mcp_gateway::validate_response(&response).expect("diagnostic state invariant");
    let Some(McpGatewayResponsePayload::ProviderStatus {
        state,
        diagnostics: Some(d),
    }) = response.payload
    else {
        panic!("missing diagnostics");
    };
    (state, d)
}

// E04-R1 independent synthetic counterexamples. Do not relax these or
// alter production source to make the review pass.
#[test]
fn independent_e04_rejects_impossible_generation_shapes() {
    use McpGatewayProviderPhase as Phase;
    for (state, diagnostics, label) in [
        (
            McpGatewayProviderState::NeverStarted,
            McpGatewayProviderDiagnostics {
                phase: Phase::Configured,
                connection_generation: Some(1),
                ..Default::default()
            },
            "configured after a connection attempt",
        ),
        (
            McpGatewayProviderState::ConnectionRetired,
            McpGatewayProviderDiagnostics {
                phase: Phase::Retired,
                connection_generation: Some(0),
                process_alive: true,
                ..Default::default()
            },
            "retired live process before any connection attempt",
        ),
    ] {
        let response = McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
            state,
            diagnostics: Some(diagnostics),
        });
        assert!(
            webcodex_core::mcp_gateway::validate_response(&response).is_err(),
            "{label}"
        );
    }
}

#[test]
fn independent_e04_terminal_stage_survives_successful_phase_transition() {
    // Controlled interleaving of the real observation/terminal-slot methods.
    // This is a state-level counterexample, not a pipe-level fault injection.
    let fixture = Fixture::new("normal", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let entry = fixture
        .manager
        .state
        .read()
        .unwrap()
        .providers
        .get("fake")
        .unwrap()
        .clone();
    let session = entry.session.lock().unwrap();
    let fault = session.as_ref().unwrap().reader_fault.clone();
    entry.update_diagnostics(|d| {
        d.phase = McpGatewayProviderPhase::Listing;
        d.tools_discovered = false;
    });
    remember_terminal_fault(&fault, ReaderFault::Malformed);
    let (_, first) = checked_diagnostics(&fixture, &provider);
    assert_eq!(first.failure_stage.as_deref(), Some("tools_list"));
    // The queued valid list reply can be consumed before the terminal error.
    // Model the exact success transition in ProviderConnection::tools_list.
    entry.update_diagnostics(|d| {
        d.phase = McpGatewayProviderPhase::Ready;
        d.tools_discovered = true;
        d.failure_stage = None;
        d.error_code = None;
    });
    let (_, second) = checked_diagnostics(&fixture, &provider);
    assert_eq!(second.connection_generation, first.connection_generation);
    assert_eq!(second.error_code, first.error_code);
    assert_eq!(second.failure_stage, first.failure_stage);
}

// E04-R2: the fixture acknowledges receipt of a real request and blocks
// before injecting the fault. Polling waits for a condition, not an assumed
// scheduling delay. The watchdog bounds an unsuccessful handshake.
fn r2_wait_marker(fixture: &Fixture, marker: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while fixture.marker_count(marker) == 0 {
        assert!(Instant::now() < deadline, "missing handshake {marker}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn r2_counts(fixture: &Fixture) -> [usize; 4] {
    ["start", "initialize", "list", "call"].map(|m| fixture.marker_count(m))
}

#[test]
fn r2_actual_transport_failure_matrix_and_busy_snapshots() {
    use McpGatewayDispatchState as Dispatch;
    use McpGatewayProviderPhase as Phase;
    for (method, phase, stage, flags, dispatch) in [
        (
            "initialize",
            Phase::Initializing,
            "initialize",
            [true, true, false, false],
            Dispatch::NotStarted,
        ),
        (
            "list",
            Phase::Listing,
            "tools_list",
            [true, true, true, false],
            Dispatch::OutcomeUnknown,
        ),
        (
            "call",
            Phase::Calling,
            "tools_call",
            [true, true, true, true],
            Dispatch::OutcomeUnknown,
        ),
    ] {
        for (fault, code) in [
            ("eof", "provider_eof"),
            ("timeout", "provider_timeout"),
            ("malformed", "provider_malformed_json"),
        ] {
            let scenario = format!("r2_{method}_{fault}");
            let fixture = Fixture::with_provider_timeout(&scenario, 5, None);
            let provider = fixture.provider();
            let before = if method == "call" {
                assert!(
                    fixture.call(&provider).error.is_none(),
                    "{scenario}: initial success"
                );
                let d = checked_diagnostics(&fixture, &provider).1;
                assert_eq!(d.last_successful_call_generation, Some(1));
                assert!(d.last_successful_call_unix_ms.is_some());
                Some(d)
            } else {
                None
            };
            let (result, counts) = std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    if method == "call" {
                        fixture.call(&provider)
                    } else {
                        fixture.list(&provider)
                    }
                });
                r2_wait_marker(&fixture, "r2-blocked");
                let counts = r2_counts(&fixture);
                for _ in 0..8 {
                    let (state, d) = checked_diagnostics(&fixture, &provider);
                    assert_eq!(state, McpGatewayProviderState::Busy, "{scenario}");
                    assert_eq!(d.phase, phase, "{scenario}");
                    assert_eq!(
                        [
                            d.process_alive,
                            d.transport_connected,
                            d.protocol_initialized,
                            d.tools_discovered
                        ],
                        flags,
                        "{scenario}"
                    );
                    assert_eq!(d.connection_generation, Some(1));
                    assert_eq!(
                        d.last_successful_call_unix_ms,
                        before.as_ref().and_then(|v| v.last_successful_call_unix_ms)
                    );
                }
                assert_eq!(r2_counts(&fixture), counts);
                fs::write(fixture.marker.with_extension("r2-release"), b"release").unwrap();
                (worker.join().unwrap(), counts)
            });
            assert_eq!(result.dispatch_state, dispatch, "{scenario}: {result:?}");
            assert_eq!(
                result.error.as_ref().map(|e| e.code.as_str()),
                Some(code),
                "{scenario}"
            );
            for _ in 0..4 {
                let (state, d) = checked_diagnostics(&fixture, &provider);
                assert_eq!(
                    state,
                    McpGatewayProviderState::ConnectionRetired,
                    "{scenario}"
                );
                assert!(
                    matches!(d.phase, Phase::Failed | Phase::Retired),
                    "{scenario}: {d:?}"
                );
                assert_eq!(
                    [
                        d.transport_connected,
                        d.protocol_initialized,
                        d.tools_discovered
                    ],
                    [false; 3]
                );
                assert_eq!(d.connection_generation, Some(1));
                assert_eq!(d.failure_stage.as_deref(), Some(stage), "{scenario}");
                assert_eq!(d.error_code.as_deref(), Some(code), "{scenario}");
                assert_eq!(
                    d.last_successful_call_unix_ms,
                    before.as_ref().and_then(|v| v.last_successful_call_unix_ms)
                );
                assert_eq!(
                    d.last_successful_call_generation,
                    before
                        .as_ref()
                        .and_then(|v| v.last_successful_call_generation)
                );
            }
            assert_eq!(
                r2_counts(&fixture),
                counts,
                "{scenario}: no replay or status I/O"
            );
            eprintln!("R2 matrix {method}/{fault}: {stage}/{code}, {dispatch:?}, passive counts {counts:?}");
        }
    }
}

#[test]
fn r2_missing_executable_and_invalid_executable_fail_before_dispatch() {
    let fixture = Fixture::new("normal", 2);
    for valid_file in [false, true] {
        let path = fixture._temp.path().join(if valid_file {
            "not-an-executable.exe"
        } else {
            "missing-provider.exe"
        });
        if valid_file {
            fs::write(&path, b"not an executable").unwrap();
        }
        let mut cfg = replacement_config(&fixture, "fake", "bad executable", "normal", 10);
        cfg.providers[0].executable = path.to_string_lossy().into_owned();
        fixture.manager.apply_config_candidate(&cfg).unwrap();
        let provider = fixture.provider();
        let result = fixture.list(&provider);
        assert_eq!(result.dispatch_state, McpGatewayDispatchState::NotStarted);
        assert_eq!(result.error.as_ref().unwrap().code, "provider_spawn_failed");
        let (_, d) = checked_diagnostics(&fixture, &provider);
        assert_eq!(d.phase, McpGatewayProviderPhase::Failed);
        assert_eq!(d.connection_generation, Some(1));
        assert_eq!(d.failure_stage.as_deref(), Some("spawn"));
        assert_eq!(
            [
                d.process_alive,
                d.transport_connected,
                d.protocol_initialized,
                d.tools_discovered
            ],
            [false; 4]
        );
        assert_eq!(r2_counts(&fixture), [0; 4]);
    }
}

#[test]
fn r2_initialize_missing_server_info_is_rejected() {
    let fixture = Fixture::new("r2_missing_server_info", 2);
    let provider = fixture.provider();
    let result = fixture.list(&provider);
    assert_eq!(result.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert!(result.error.is_some());
    let (_, d) = checked_diagnostics(&fixture, &provider);
    assert_eq!(d.failure_stage.as_deref(), Some("initialize"));
    assert_eq!(d.connection_generation, Some(1));
    assert!(!d.protocol_initialized && !d.tools_discovered);
    assert_eq!(r2_counts(&fixture), [1, 1, 0, 0]);
}

#[test]
fn r2_exit_after_initialize_before_list_is_passively_detected() {
    let fixture = Fixture::new("r2_exit_after_initialize", 2);
    let provider = fixture.provider();
    let entry = fixture
        .manager
        .state
        .read()
        .unwrap()
        .providers
        .get("fake")
        .unwrap()
        .clone();
    // Isolate the real initialization from the first list at the connection
    // boundary, without inventing a public initialize-only RPC.
    entry
        .with_connection(Duration::from_secs(10), || Ok(()), |_, _| Ok(()))
        .unwrap_or_else(|_| panic!("initialize failed"));
    r2_wait_marker(&fixture, "initialized");
    let (state, d) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::Healthy);
    assert_eq!(d.phase, McpGatewayProviderPhase::Initialized);
    assert_eq!(
        [
            d.process_alive,
            d.transport_connected,
            d.protocol_initialized,
            d.tools_discovered
        ],
        [true, true, true, false]
    );
    let started = Instant::now();
    fs::write(fixture.marker.with_extension("r2-exit"), b"exit").unwrap();
    loop {
        let (state, d) = checked_diagnostics(&fixture, &provider);
        if !d.transport_connected && !d.process_alive {
            assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
            assert_eq!(d.failure_stage.as_deref(), Some("idle"));
            assert_eq!(d.error_code.as_deref(), Some("provider_eof"));
            assert_eq!(d.connection_generation, Some(1));
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(started.elapsed() <= Duration::from_secs(2));
    assert_eq!(r2_counts(&fixture), [1, 1, 0, 0]);
}

#[test]
fn r2_cleanup_unconfirmed_exit_preserves_last_observed_process_fact() {
    // Inject the OS observation at the exact production cleanup boundary.
    // No permission changes, production process or real OS failure required.
    for outcome in [
        Ok(false),
        Err(std::io::ErrorKind::PermissionDenied.into()),
        Ok(true),
    ] {
        let confirmed = matches!(outcome, Ok(true));
        let mut outcome = Some(outcome);
        let exited = wait_for_provider_exit(Instant::now(), || outcome.take().expect("one probe"));
        assert_eq!(exited, confirmed);
        let mut d = McpGatewayProviderDiagnostics {
            phase: McpGatewayProviderPhase::Failed,
            connection_generation: Some(1),
            process_alive: true,
            failure_stage: Some("tools_call".into()),
            error_code: Some("provider_timeout".into()),
            negotiated_protocol_version: Some("2025-11-25".into()),
            last_successful_call_unix_ms: Some(123),
            last_successful_call_generation: Some(1),
            ..Default::default()
        };
        retire_provider_snapshot(&mut d, exited);
        assert_eq!(d.phase, McpGatewayProviderPhase::Retired);
        assert_eq!(d.process_alive, !confirmed);
        assert_eq!(
            [
                d.transport_connected,
                d.protocol_initialized,
                d.tools_discovered
            ],
            [false; 3]
        );
        assert_eq!(d.failure_stage.as_deref(), Some("tools_call"));
        assert_eq!(d.error_code.as_deref(), Some("provider_timeout"));
        assert_eq!(d.last_successful_call_unix_ms, Some(123));
        assert_eq!(d.last_successful_call_generation, Some(1));
        webcodex_core::mcp_gateway::validate_response(&McpGatewayResponse::success(
            McpGatewayResponsePayload::ProviderStatus {
                state: McpGatewayProviderState::ConnectionRetired,
                diagnostics: Some(d),
            },
        ))
        .unwrap();
    }
}

#[test]
fn r2_replaced_instance_does_not_inherit_history_or_accept_old_requests() {
    let fixture = Fixture::new("normal", 2);
    let old = fixture.provider();
    assert!(fixture.call(&old).error.is_none());
    let (_, before) = checked_diagnostics(&fixture, &old);
    assert_eq!(before.last_successful_call_generation, Some(1));
    assert!(before.last_successful_call_unix_ms.is_some());
    fixture
        .manager
        .apply_config_candidate(&replacement_config(
            &fixture, "fake", "renamed", "normal", 10,
        ))
        .unwrap();
    let new = fixture.provider();
    assert_ne!(old.provider_instance_id, new.provider_instance_id);
    let (_, d) = checked_diagnostics(&fixture, &new);
    assert_eq!(d.phase, McpGatewayProviderPhase::Configured);
    assert_eq!(d.connection_generation, Some(0));
    assert_eq!(d.last_successful_call_generation, None);
    assert_eq!(d.last_successful_call_unix_ms, None);
    assert_eq!(
        fixture.call(&old).dispatch_state,
        McpGatewayDispatchState::NotStarted
    );
    assert_eq!(r2_counts(&fixture), [1, 1, 1, 1]);
    assert!(fixture.list(&new).error.is_none());
    let (_, d) = checked_diagnostics(&fixture, &new);
    assert_eq!(d.connection_generation, Some(1));
    assert_eq!(d.last_successful_call_generation, None);
    assert_eq!(d.last_successful_call_unix_ms, None);
}

// E04-R3 independent review only. Preserve the original R1/R2 tests.
#[test]
fn r3_queued_valid_response_cannot_erase_terminal_stage() {
    use McpGatewayProviderPhase as Phase;
    for method in ["list", "call"] {
        for fault in ["eof", "malformed"] {
            let scenario = format!("r3_queued_{method}_{fault}");
            let fixture = Fixture::new(&scenario, 10);
            let provider = fixture.provider();
            let entry = fixture.manager.state.read().unwrap().providers["fake"].clone();
            let (response, first, started) = std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    if method == "list" {
                        fixture.list(&provider)
                    } else {
                        fixture.call(&provider)
                    }
                });
                r2_wait_marker(&fixture, "r3-queued");
                // The worker is waiting on real pipe I/O. Hold the exact
                // observation lock so the success transition cannot overtake
                // the FIFO valid response followed by the terminal frame.
                let observation = entry.diagnostics.lock().unwrap();
                let slot = observation.reader_fault.as_ref().unwrap().clone();
                assert!(slot.lock().unwrap().first.is_none());
                let started = Instant::now();
                fs::write(fixture.marker.with_extension("r3-release"), b"go").unwrap();
                let first = loop {
                    if let Some(first) = slot.lock().unwrap().first {
                        break first;
                    }
                    assert!(started.elapsed() < Duration::from_secs(2), "{scenario}");
                    std::thread::sleep(Duration::from_millis(2));
                };
                drop(observation);
                (worker.join().unwrap(), first, started)
            });
            let expected_stage = if method == "list" {
                "tools_list"
            } else {
                "tools_call"
            };
            let expected_code = if fault == "eof" {
                "provider_eof"
            } else {
                "provider_malformed_json"
            };
            assert_eq!(first.0.as_str(), expected_stage, "{scenario}");
            assert_eq!(first.1, expected_code, "{scenario}");
            let (state, d) = checked_diagnostics(&fixture, &provider);
            let elapsed = started.elapsed();
            eprintln!(
                "R3 queued {scenario}: response={:?}, stage={:?}, code={:?}, elapsed_ms={}",
                response.dispatch_state,
                d.failure_stage,
                d.error_code,
                elapsed.as_millis()
            );
            assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
            assert!(matches!(d.phase, Phase::Failed | Phase::Retired));
            assert_eq!(d.connection_generation, Some(1));
            assert_eq!(d.failure_stage.as_deref(), Some(expected_stage));
            assert_eq!(d.error_code.as_deref(), Some(expected_code));
            assert!(!d.transport_connected && !d.protocol_initialized && !d.tools_discovered);
            assert!(elapsed <= Duration::from_secs(2), "{scenario}");
            assert!(
                response.error.is_none(),
                "valid FIFO result lost: {scenario}: {response:?}"
            );
            assert_eq!(response.dispatch_state, McpGatewayDispatchState::Completed);
            assert_eq!(
                d.last_successful_call_generation,
                if method == "call" { Some(1) } else { None }
            );
            assert_eq!(d.last_successful_call_unix_ms.is_some(), method == "call");
            assert_eq!(
                r2_counts(&fixture),
                [1, 1, 1, usize::from(method == "call")]
            );
            assert_eq!(fixture.marker_count("client-ping"), 0);
        }
    }
}

#[test]
fn r3_related_invalid_results_preserve_existing_success_history() {
    use McpGatewayProviderPhase as Phase;
    for (kind, links, embedded) in [
        ("bad_result", true, true),
        ("unknown_content_result", true, true),
        ("oversized_result", true, true),
        ("rpc_error", true, true),
        ("invalid_image_base64", true, true),
        ("missing_image_data", true, true),
        ("missing_image_mime", true, true),
        ("invalid_image_mime", true, true),
        ("mismatched_image_mime", true, true),
        ("oversized_image", true, true),
        ("missing_resource_link_uri", true, true),
        ("invalid_resource_link_metadata", true, true),
        ("oversized_resource_link", true, true),
        ("resource_link_result", false, true),
        ("embedded_resource", true, false),
    ] {
        let fixture = Fixture::new(&format!("r3_history_{kind}"), 10);
        let provider = fixture.provider();
        assert!(fixture.call(&provider).error.is_none(), "{kind}");
        let (_, before) = checked_diagnostics(&fixture, &provider);
        assert_eq!(before.last_successful_call_generation, Some(1));
        assert!(before.last_successful_call_unix_ms.is_some());
        let result = fixture.call_with_capabilities(&provider, links, embedded);
        let (_, d) = checked_diagnostics(&fixture, &provider);
        eprintln!(
            "R3 history {kind}: {:?} {:?}",
            result.dispatch_state, d.error_code
        );
        assert_eq!(
            result.dispatch_state,
            McpGatewayDispatchState::OutcomeUnknown,
            "{kind}"
        );
        assert!(result.error.is_some(), "{kind}");
        assert!(
            matches!(d.phase, Phase::Ready | Phase::Failed | Phase::Retired),
            "{kind}"
        );
        assert_eq!(d.connection_generation, Some(1));
        assert_eq!(
            d.last_successful_call_unix_ms, before.last_successful_call_unix_ms,
            "{kind}"
        );
        assert_eq!(
            d.last_successful_call_generation, before.last_successful_call_generation,
            "{kind}"
        );
        assert_eq!(d.failure_stage.as_deref(), Some("tools_call"), "{kind}");
        assert_eq!(r2_counts(&fixture), [1, 1, 2, 2], "{kind}");
    }
}

#[test]
fn r3_local_retirement_and_zero_generation_are_coherent() {
    use McpGatewayProviderPhase as Phase;
    for started in [false, true] {
        let fixture = Fixture::new("normal", 10);
        let provider = fixture.provider();
        let entry = fixture.manager.state.read().unwrap().providers["fake"].clone();
        if started {
            assert!(fixture.call(&provider).error.is_none());
        }
        let before = entry.diagnostics_snapshot();
        let slot = entry.diagnostics.lock().unwrap().reader_fault.clone();
        entry.retire_connection_nonblocking();
        let (state, d) = entry.status_snapshot();
        assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
        assert_eq!(d.phase, Phase::Retired);
        assert_eq!(d.connection_generation, Some(u64::from(started)));
        assert!(!d.transport_connected && !d.protocol_initialized && !d.tools_discovered);
        assert_eq!(
            d.last_successful_call_generation,
            before.last_successful_call_generation
        );
        assert_eq!(
            d.last_successful_call_unix_ms,
            before.last_successful_call_unix_ms
        );
        assert!(d.failure_stage.is_none() && d.error_code.is_none());
        if !started {
            assert!(!d.process_alive);
        }
        if let Some(slot) = slot {
            let slot = slot.lock().unwrap();
            assert!(slot.retiring);
            assert!(slot.first.is_none(), "local cleanup is not remote EOF");
        }
        webcodex_core::mcp_gateway::validate_response(&McpGatewayResponse::success(
            McpGatewayResponsePayload::ProviderStatus {
                state,
                diagnostics: Some(d),
            },
        ))
        .unwrap();
        assert_eq!(fixture.marker_count("start"), usize::from(started));
        assert_eq!(fixture.marker_count("call"), usize::from(started));
    }
}

#[test]
fn r3_core_rejects_impossible_zero_generation_call_failure() {
    use McpGatewayProviderPhase as Phase;
    let mut accepted = Vec::new();
    for (state, phase, label) in [
        (
            McpGatewayProviderState::NeverStarted,
            Phase::Configured,
            "configured",
        ),
        (
            McpGatewayProviderState::ConnectionRetired,
            Phase::Retired,
            "never-started retired",
        ),
    ] {
        let response = McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
            state,
            diagnostics: Some(McpGatewayProviderDiagnostics {
                phase,
                connection_generation: Some(0),
                failure_stage: Some("tools_call".into()),
                error_code: Some("provider_timeout".into()),
                ..Default::default()
            }),
        });
        if webcodex_core::mcp_gateway::validate_response(&response).is_ok() {
            accepted.push(label);
        }
    }
    assert!(
        accepted.is_empty(),
        "zero-generation tools/call failure accepted: {accepted:?}"
    );
}

// R4 retains the R3 oracle but injects the writer-start error at the real
// production startup seam. The old R3 sequence manually dropped the child
// before reporting the error; it bypassed the new failure-before-cleanup path.
fn r4_inject_worker_failure(
    fail_at: usize,
    remote_first: bool,
    expected: &'static str,
) -> McpGatewayProviderDiagnostics {
    let fixture = Fixture::new(
        if remote_first {
            "r4_spawn_exit"
        } else {
            "normal"
        },
        10,
    );
    let provider = fixture.provider();
    let entry = fixture.manager.state.read().unwrap().providers["fake"].clone();
    entry.update_diagnostics(|d| {
        d.phase = McpGatewayProviderPhase::Spawning;
        d.connection_generation = Some(1);
    });
    let mut starts = 0;
    let mut workers = Vec::new();
    let result = ProviderConnection::spawn_with_worker_start(
        &entry.config,
        Duration::from_secs(10),
        entry.diagnostics.clone(),
        |name, work| {
            starts += 1;
            if starts == fail_at {
                r2_wait_marker(&fixture, "start");
                let slot = entry
                    .diagnostics
                    .lock()
                    .unwrap()
                    .reader_fault
                    .clone()
                    .unwrap();
                if remote_first {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while terminal_fault(&slot).is_none() {
                        assert!(Instant::now() < deadline, "remote EOF not published");
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    assert_eq!(terminal_fault(&slot), Some("provider_eof"));
                } else {
                    assert!(slot.lock().unwrap().first.is_none());
                }
                // Match std::thread::Builder::spawn failure: the passed
                // closure is destroyed before the caller receives Err.
                drop(work);
                return Err(std::io::Error::other("synthetic worker start failure"));
            }
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let handle = std::thread::Builder::new().name(name).spawn(move || {
                work();
                let _ = done_tx.send(());
            })?;
            workers.push((handle, done_rx));
            Ok(())
        },
        None,
    );
    let failure = match result {
        Err(failure) => failure,
        Ok(_) => panic!("injected worker failure was ignored"),
    };
    for (handle, done) in workers {
        done.recv_timeout(Duration::from_secs(3))
            .expect("owned worker cleanup");
        handle.join().unwrap();
    }
    assert_eq!(starts, fail_at);
    assert_eq!(failure.code, expected);
    assert_eq!(failure.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert!(failure.fatal);
    let slot = entry
        .diagnostics
        .lock()
        .unwrap()
        .reader_fault
        .clone()
        .unwrap();
    assert!(slot.lock().unwrap().retiring);
    assert_eq!(terminal_fault(&slot), Some(expected));
    let (state, d) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
    assert_eq!(d.phase, McpGatewayProviderPhase::Failed);
    assert_eq!(d.connection_generation, Some(1));
    assert!(
        !d.process_alive
            && !d.transport_connected
            && !d.protocol_initialized
            && !d.tools_discovered
    );
    assert_eq!(d.last_successful_call_generation, None);
    assert_eq!(d.last_successful_call_unix_ms, None);
    assert_eq!(r2_counts(&fixture), [1, 0, 0, 0]);
    eprintln!(
        "R4 startup worker {fail_at}, remote_first={remote_first}: {:?} {:?}",
        d.failure_stage, d.error_code
    );
    d
}

#[test]
fn r3_spawn_cleanup_eof_cannot_replace_known_local_setup_failure() {
    let d = r4_inject_worker_failure(2, false, "provider_writer_unavailable");
    assert_eq!(d.failure_stage.as_deref(), Some("spawn"));
    assert_eq!(d.error_code.as_deref(), Some("provider_writer_unavailable"));
}

#[test]
fn r4_other_worker_failures_and_true_remote_first_are_preserved() {
    for (step, remote_first, code) in [
        (1, false, "provider_reader_unavailable"),
        (3, false, "provider_reader_unavailable"),
        (2, true, "provider_eof"),
    ] {
        let d = r4_inject_worker_failure(step, remote_first, code);
        assert_eq!(d.failure_stage.as_deref(), Some("spawn"));
        assert_eq!(d.error_code.as_deref(), Some(code));
    }
}

#[test]
fn r6_rare_setup_early_returns_preserve_first_cause_and_old_history() {
    for (fault, stage, code, expected_workers, init_count) in [
        (
            SetupFault::MissingStdin,
            "spawn",
            "provider_stdio_unavailable",
            0,
            0,
        ),
        (
            SetupFault::MissingStdout,
            "spawn",
            "provider_stdio_unavailable",
            0,
            0,
        ),
        (
            SetupFault::MissingStderr,
            "spawn",
            "provider_stdio_unavailable",
            0,
            0,
        ),
        (
            SetupFault::RuntimeBuild,
            "spawn",
            "provider_runtime_unavailable",
            3,
            0,
        ),
        (
            SetupFault::MissingPeerInfo,
            "initialize",
            "provider_initialize_invalid",
            3,
            1,
        ),
    ] {
        let fixture = Fixture::new("normal", 10);
        let provider = fixture.provider();
        let entry = fixture.manager.state.read().unwrap().providers["fake"].clone();
        entry.update_diagnostics(|d| {
            d.phase = McpGatewayProviderPhase::Spawning;
            d.connection_generation = Some(2);
            d.last_successful_call_generation = Some(1);
            d.last_successful_call_unix_ms = Some(123);
        });
        let mut workers = Vec::new();
        let result = ProviderConnection::spawn_with_worker_start(
            &entry.config,
            Duration::from_secs(10),
            entry.diagnostics.clone(),
            |name, work| {
                let (done_tx, done_rx) = std::sync::mpsc::channel();
                let handle = std::thread::Builder::new().name(name).spawn(move || {
                    work();
                    let _ = done_tx.send(());
                })?;
                workers.push((handle, done_rx));
                Ok(())
            },
            Some(fault),
        );
        let failure = match result {
            Err(failure) => failure,
            Ok(_) => panic!("injected setup failure was ignored: {fault:?}"),
        };
        assert_eq!(workers.len(), expected_workers);
        for (handle, done) in workers {
            done.recv_timeout(Duration::from_secs(3))
                .expect("owned worker cleanup");
            handle.join().unwrap();
        }
        assert_eq!(failure.code, code, "{fault:?}");
        assert_eq!(failure.dispatch_state, McpGatewayDispatchState::NotStarted);
        assert!(failure.fatal);
        let (state, d) = checked_diagnostics(&fixture, &provider);
        assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
        assert_eq!(d.phase, McpGatewayProviderPhase::Failed);
        assert_eq!(d.connection_generation, Some(2));
        assert_eq!(d.failure_stage.as_deref(), Some(stage));
        assert_eq!(d.error_code.as_deref(), Some(code));
        assert!(d.negotiated_protocol_version.is_none());
        assert_eq!(d.last_successful_call_generation, Some(1));
        assert_eq!(d.last_successful_call_unix_ms, Some(123));
        assert!(
            !d.process_alive
                && !d.transport_connected
                && !d.protocol_initialized
                && !d.tools_discovered
        );
        if let Some(slot) = entry.diagnostics.lock().unwrap().reader_fault.clone() {
            assert!(slot.lock().unwrap().retiring);
            assert_eq!(terminal_fault(&slot), Some(code));
        }
        let counts = r2_counts(&fixture);
        assert!(counts[0] <= 1);
        assert_eq!([counts[1], counts[2], counts[3]], [init_count, 0, 0]);
        eprintln!("R6 {fault:?}: {stage}/{code}, counts={counts:?}, old history preserved");
    }
}

#[test]
fn r6_spawn_terminal_event_fences_initialize_before_send() {
    let fixture = Fixture::new("r4_spawn_exit", 10);
    let provider = fixture.provider();
    let entry = fixture.manager.state.read().unwrap().providers["fake"].clone();
    entry.update_diagnostics(|d| {
        d.phase = McpGatewayProviderPhase::Spawning;
        d.connection_generation = Some(1);
    });
    let mut workers = Vec::new();
    let result = ProviderConnection::spawn_with_worker_start(
        &entry.config,
        Duration::from_secs(10),
        entry.diagnostics.clone(),
        |name, work| {
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let handle = std::thread::Builder::new().name(name).spawn(move || {
                work();
                let _ = done_tx.send(());
            })?;
            workers.push((handle, done_rx));
            if workers.len() == 1 {
                r2_wait_marker(&fixture, "start");
                let slot = entry
                    .diagnostics
                    .lock()
                    .unwrap()
                    .reader_fault
                    .clone()
                    .unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                while terminal_fault(&slot).is_none() {
                    assert!(Instant::now() < deadline, "remote EOF not published");
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(terminal_fault(&slot), Some("provider_eof"));
            }
            Ok(())
        },
        None,
    );
    let failure = match result {
        Err(failure) => failure,
        Ok(_) => panic!("terminal spawn incorrectly initialized"),
    };
    assert_eq!(workers.len(), 3);
    for (handle, done) in workers {
        done.recv_timeout(Duration::from_secs(3))
            .expect("owned worker cleanup");
        handle.join().unwrap();
    }
    assert_eq!(failure.code, "provider_eof");
    assert_eq!(failure.dispatch_state, McpGatewayDispatchState::NotStarted);
    let (state, d) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
    assert_eq!(d.phase, McpGatewayProviderPhase::Failed);
    assert_eq!(d.failure_stage.as_deref(), Some("spawn"));
    assert_eq!(d.error_code.as_deref(), Some("provider_eof"));
    assert!(d.negotiated_protocol_version.is_none());
    assert!(
        !d.process_alive
            && !d.transport_connected
            && !d.protocol_initialized
            && !d.tools_discovered
    );
    assert_eq!(r2_counts(&fixture), [1, 0, 0, 0]);
}

#[test]
fn r4_initialize_timeout_is_not_cleanup_eof() {
    let fixture = Fixture::with_provider_timeout("r4_init_wait_stdin_close", 5, None);
    let provider = fixture.provider();
    let result = fixture.call(&provider);
    assert_eq!(result.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(result.error.as_ref().unwrap().code, "provider_timeout");
    let (state, d) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
    assert_eq!(d.phase, McpGatewayProviderPhase::Failed);
    assert_eq!(d.failure_stage.as_deref(), Some("initialize"));
    assert_eq!(d.error_code.as_deref(), Some("provider_timeout"));
    assert_eq!(d.connection_generation, Some(1));
    assert!(!d.transport_connected && !d.protocol_initialized && !d.tools_discovered);
    assert_eq!(r2_counts(&fixture), [1, 1, 0, 0]);
}

#[test]
fn r4_child_probe_failure_is_not_exit_and_preserves_first_event() {
    for remote_first in [false, true] {
        let slot = Arc::new(Mutex::new(TerminalObservation {
            stage: ProviderFailureStage::Idle,
            first: None,
            service_started: true,
            service_ended: false,
            retiring: false,
        }));
        let observation = Arc::new(Mutex::new(ProviderObservation {
            snapshot: McpGatewayProviderDiagnostics {
                phase: McpGatewayProviderPhase::Ready,
                process_alive: true,
                transport_connected: true,
                protocol_initialized: true,
                tools_discovered: true,
                connection_generation: Some(1),
                negotiated_protocol_version: Some("2025-06-18".into()),
                last_successful_call_unix_ms: Some(123),
                last_successful_call_generation: Some(1),
                ..Default::default()
            },
            reader_fault: Some(slot.clone()),
        }));
        if remote_first {
            remember_terminal_fault(&slot, ReaderFault::Malformed);
        }
        let expected = if remote_first {
            "provider_malformed_json"
        } else {
            "provider_unavailable"
        };
        assert_eq!(
            observe_provider_child(
                &observation,
                Err(std::io::ErrorKind::PermissionDenied.into())
            ),
            Some(expected)
        );
        {
            let d = observation.lock().unwrap().snapshot.clone();
            assert!(d.process_alive);
            assert!(!d.transport_connected && !d.protocol_initialized && !d.tools_discovered);
            assert_eq!(d.phase, McpGatewayProviderPhase::Failed);
            assert_eq!(d.error_code.as_deref(), Some(expected));
            assert_eq!(d.failure_stage.as_deref(), Some("idle"));
            assert_eq!(d.last_successful_call_unix_ms, Some(123));
            assert_eq!(d.last_successful_call_generation, Some(1));
            webcodex_core::mcp_gateway::validate_response(&McpGatewayResponse::success(
                McpGatewayResponsePayload::ProviderStatus {
                    state: McpGatewayProviderState::Busy,
                    diagnostics: Some(d),
                },
            ))
            .unwrap();
        }
        assert_eq!(
            observe_provider_child(&observation, Ok(true)),
            Some(expected)
        );
        let d = observation.lock().unwrap().snapshot.clone();
        assert!(!d.process_alive && !d.transport_connected);
        assert_eq!(d.error_code.as_deref(), Some(expected));
        assert_eq!(d.last_successful_call_generation, Some(1));
        webcodex_core::mcp_gateway::validate_response(&McpGatewayResponse::success(
            McpGatewayResponsePayload::ProviderStatus {
                state: McpGatewayProviderState::ConnectionRetired,
                diagnostics: Some(d),
            },
        ))
        .unwrap();
    }
}

#[test]
fn r4_poisoned_unstarted_session_is_local_retirement_not_remote_failure() {
    let fixture = Fixture::new("normal", 10);
    let provider = fixture.provider();
    let entry = fixture.manager.state.read().unwrap().providers["fake"].clone();
    // Poison only the private synthetic instance's admission mutex.
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = entry.session.lock().unwrap();
        panic!("intentional fixture session poison");
    }));
    assert!(poisoned.is_err());
    let (state, d) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
    assert_eq!(d.phase, McpGatewayProviderPhase::Retired);
    assert_eq!(d.connection_generation, Some(0));
    assert_eq!(d.failure_stage.as_deref(), Some("idle"));
    assert_eq!(d.error_code.as_deref(), Some("provider_unavailable"));
    assert!(
        !d.process_alive
            && !d.transport_connected
            && !d.protocol_initialized
            && !d.tools_discovered
    );
    assert_eq!(
        fixture.call(&provider).dispatch_state,
        McpGatewayDispatchState::NotStarted
    );
    assert_eq!(r2_counts(&fixture), [0, 0, 0, 0]);
}

// Evidence for D-R4-IDLE-A only; it is not approval to amend the frozen matrix.
#[test]
fn r4_idle_silence_does_not_manufacture_timeout_or_protocol_traffic() {
    let fixture = Fixture::with_provider_timeout("normal", 5, None);
    let provider = fixture.provider();
    let entry = fixture.manager.state.read().unwrap().providers["fake"].clone();
    let configured_timeout = entry.request_timeout(Duration::from_secs(5));
    assert_eq!(configured_timeout, Duration::from_secs(5));
    assert!(fixture.call(&provider).error.is_none());
    let (state, before) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::Healthy);
    assert_eq!(before.phase, McpGatewayProviderPhase::Ready);
    assert_eq!(before.connection_generation, Some(1));
    assert_eq!(before.last_successful_call_generation, Some(1));
    assert!(before.last_successful_call_unix_ms.is_some());
    let counts = r2_counts(&fixture);
    let started = Instant::now();
    let mut reads = 0;
    while started.elapsed() <= configured_timeout {
        let (state, d) = checked_diagnostics(&fixture, &provider);
        assert_eq!(state, McpGatewayProviderState::Healthy);
        assert_eq!(d, before);
        reads += 1;
        std::thread::sleep(Duration::from_millis(50));
    }
    let (state, after) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::Healthy);
    assert_eq!(after, before);
    assert!(started.elapsed() > configured_timeout);
    assert!(reads > 1);
    assert_eq!(r2_counts(&fixture), counts);
    // Real explicit list is the FIFO barrier: any earlier client ping would
    // have been consumed and counted by the synthetic provider.
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("client-ping"), 0);
    assert_eq!(r2_counts(&fixture), [1, 1, 2, 1]);
    assert_eq!(
        fixture.provider().provider_instance_id,
        provider.provider_instance_id
    );
    assert_eq!(checked_diagnostics(&fixture, &provider).1, before);
    eprintln!(
        "R4 idle silence: elapsed_ms={}, timeout_ms={}, status_reads={}, implicit_ping=0",
        started.elapsed().as_millis(),
        configured_timeout.as_millis(),
        reads + 1
    );
}

#[test]
fn r3_status_does_not_send_client_ping() {
    let fixture = Fixture::new("normal", 10);
    let provider = fixture.provider();
    assert!(fixture.call(&provider).error.is_none());
    let counts = r2_counts(&fixture);
    for _ in 0..16 {
        let (state, d) = checked_diagnostics(&fixture, &provider);
        assert_eq!(state, McpGatewayProviderState::Healthy);
        assert_eq!(d.phase, McpGatewayProviderPhase::Ready);
    }
    assert_eq!(r2_counts(&fixture), counts);
    // A real explicit request is a FIFO barrier for preceding STDIO traffic.
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("client-ping"), 0);
    assert_eq!(r2_counts(&fixture), [1, 1, 2, 1]);
}

#[test]
fn diagnostics_busy_snapshot_preserves_first_terminal_signal_and_generation() {
    let fixture = Fixture::new("normal", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let entry = fixture
        .manager
        .state
        .read()
        .unwrap()
        .providers
        .get("fake")
        .unwrap()
        .clone();
    let session = entry.session.lock().unwrap();
    let old_fault = session.as_ref().unwrap().reader_fault.clone();
    remember_terminal_fault(&old_fault, ReaderFault::Malformed);
    remember_terminal_fault(&old_fault, ReaderFault::Eof);
    let (state, snapshot) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::Busy);
    assert_eq!(snapshot.phase, McpGatewayProviderPhase::Failed);
    assert_eq!(snapshot.connection_generation, Some(1));
    assert!(snapshot.process_alive);
    assert!(!snapshot.transport_connected);
    assert_eq!(snapshot.failure_stage.as_deref(), Some("idle"));
    assert_eq!(snapshot.error_code.as_deref(), terminal_fault(&old_fault));
    assert_eq!(fixture.marker_count("start"), 1);
    assert_eq!(fixture.marker_count("list"), 1);
    drop(session);

    assert!(fixture.list(&provider).error.is_none());
    remember_terminal_fault(&old_fault, ReaderFault::Io);
    let (state, snapshot) = checked_diagnostics(&fixture, &provider);
    assert_eq!(state, McpGatewayProviderState::Healthy);
    assert_eq!(snapshot.phase, McpGatewayProviderPhase::Ready);
    assert_eq!(snapshot.connection_generation, Some(2));
    assert!(snapshot.transport_connected);
    assert_eq!(snapshot.error_code, None);
    assert_eq!(fixture.marker_count("start"), 2);
    assert_eq!(fixture.marker_count("list"), 2);
}

#[test]
fn diagnostics_discovery_failures_are_not_ready_even_after_prior_success() {
    for scenario in ["bad_tools", "pagination_loop", "bad_second_list"] {
        let fixture = Fixture::new(scenario, 2);
        let provider = fixture.provider();
        if scenario == "bad_second_list" {
            assert!(fixture.list(&provider).error.is_none());
            assert_eq!(
                checked_diagnostics(&fixture, &provider).1.phase,
                McpGatewayProviderPhase::Ready
            );
        }
        let result = fixture.list(&provider);
        assert!(result.error.is_some(), "{scenario}");
        let (state, d) = checked_diagnostics(&fixture, &provider);
        assert_eq!(
            state,
            McpGatewayProviderState::Healthy,
            "transport remains reusable"
        );
        assert_eq!(d.phase, McpGatewayProviderPhase::Initialized, "{scenario}");
        assert!(d.protocol_initialized && !d.tools_discovered);
        assert_eq!(d.failure_stage.as_deref(), Some("tools_list"));
        assert_eq!(
            d.error_code.as_deref(),
            result.error.as_ref().map(|e| e.code.as_str())
        );
        assert_eq!(fixture.marker_count("start"), 1);
    }
}

#[test]
fn diagnostics_only_valid_non_error_business_results_update_success() {
    let fixture = Fixture::new("success_then_business_error", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(
        checked_diagnostics(&fixture, &provider)
            .1
            .last_successful_call_unix_ms,
        None
    );
    assert!(fixture.call(&provider).error.is_none());
    let (_, before) = checked_diagnostics(&fixture, &provider);
    assert!(before.last_successful_call_unix_ms.is_some());
    assert_eq!(before.last_successful_call_generation, Some(1));
    let error = fixture.call(&provider);
    let Some(McpGatewayResponsePayload::ToolResult { result }) = error.payload else {
        panic!("expected legal business result")
    };
    assert!(result.is_error);
    let (_, after) = checked_diagnostics(&fixture, &provider);
    assert_eq!(after.phase, McpGatewayProviderPhase::Ready);
    assert_eq!(
        after.last_successful_call_unix_ms,
        before.last_successful_call_unix_ms
    );
    assert_eq!(
        after.last_successful_call_generation,
        before.last_successful_call_generation
    );
    assert_eq!(after.failure_stage.as_deref(), Some("tools_call"));
    assert_eq!(after.error_code.as_deref(), Some("provider_business_error"));
    assert_eq!(fixture.marker_count("call"), 2);
}

#[test]
fn diagnostics_rejected_results_exit_calling_without_success() {
    for scenario in [
        "bad_result",
        "unknown_content_result",
        "oversized_result",
        "rpc_error",
    ] {
        let fixture = Fixture::new(scenario, 2);
        let provider = fixture.provider();
        assert!(fixture.list(&provider).error.is_none());
        let result = fixture.call(&provider);
        assert_eq!(
            result.dispatch_state,
            McpGatewayDispatchState::OutcomeUnknown
        );
        let (_, d) = checked_diagnostics(&fixture, &provider);
        assert_eq!(d.phase, McpGatewayProviderPhase::Ready, "{scenario}");
        assert_eq!(d.failure_stage.as_deref(), Some("tools_call"));
        assert_eq!(
            d.error_code.as_deref(),
            result.error.as_ref().map(|e| e.code.as_str())
        );
        assert!(d.last_successful_call_unix_ms.is_none());
        assert_eq!(fixture.marker_count("call"), 1);
    }
}

#[test]
fn diagnostics_idle_fault_is_passive_and_next_generation_retains_history() {
    for (scenario, code) in [
        ("idle_close_stdout", "provider_eof"),
        ("idle_malformed", "provider_malformed_json"),
    ] {
        let fixture = Fixture::new(scenario, 2);
        let provider = fixture.provider();
        assert!(fixture.list(&provider).error.is_none());
        assert!(fixture.call(&provider).error.is_none());
        let (_, before) = checked_diagnostics(&fixture, &provider);
        assert_eq!(before.phase, McpGatewayProviderPhase::Ready);
        assert_eq!(before.connection_generation, Some(1));
        let started = Instant::now();
        fs::write(fixture.marker.with_extension("idle-fault"), b"trigger").unwrap();
        let (state, d) = loop {
            let (state, d) = checked_diagnostics(&fixture, &provider);
            if !d.transport_connected {
                break (state, d);
            }
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{scenario} did not propagate"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(started.elapsed() <= Duration::from_secs(2));
        assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
        assert_eq!(d.phase, McpGatewayProviderPhase::Failed);
        assert!(
            d.process_alive,
            "fixture remains alive after terminal transport"
        );
        assert!(!d.protocol_initialized && !d.tools_discovered);
        assert_eq!(d.failure_stage.as_deref(), Some("idle"));
        assert_eq!(d.error_code.as_deref(), Some(code));
        assert_eq!(d.last_successful_call_generation, Some(1));
        for _ in 0..4 {
            let (state, next) = checked_diagnostics(&fixture, &provider);
            assert_eq!(state, McpGatewayProviderState::ConnectionRetired);
            assert_eq!(next, d);
        }
        assert_eq!(fixture.marker_count("start"), 1);
        assert_eq!(fixture.marker_count("initialize"), 1);
        assert_eq!(fixture.marker_count("list"), 2);
        assert_eq!(fixture.marker_count("call"), 1);
        assert!(fixture.list(&provider).error.is_none());
        let (_, recovered) = checked_diagnostics(&fixture, &provider);
        assert_eq!(recovered.connection_generation, Some(2));
        assert_eq!(recovered.last_successful_call_generation, Some(1));
        assert_eq!(
            recovered.last_successful_call_unix_ms,
            before.last_successful_call_unix_ms
        );
        assert!(recovered.tools_discovered && recovered.transport_connected);
        assert!(recovered.failure_stage.is_none());
        assert_eq!(fixture.marker_count("start"), 2);
        assert_eq!(fixture.marker_count("call"), 1);
        assert!(fixture.call(&provider).error.is_none());
        assert_eq!(
            checked_diagnostics(&fixture, &provider)
                .1
                .last_successful_call_generation,
            Some(2)
        );
        assert_eq!(fixture.marker_count("call"), 2);
    }
}

#[test]
fn provider_status_reaps_an_exited_connection_without_restarting_it() {
    let fixture = Fixture::new("exit_after_list", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    std::thread::sleep(Duration::from_millis(50));

    assert_eq!(
        provider_state(fixture.status(&provider)),
        McpGatewayProviderState::ConnectionRetired
    );
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn provider_callback_is_rejected_without_terminating_original_tool_call() {
    let fixture = Fixture::new("callback", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    assert!(response.error.is_none(), "{:?}", response.error);
    assert_eq!(fixture.marker_count("callback-rejected"), 1);
    assert_eq!(fixture.marker_count("call"), 1);
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn provider_ping_during_initialize_does_not_block_handshake() {
    let fixture = Fixture::new("init_ping", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("init-ping-ok"), 1);
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn provider_ping_during_tool_execution_does_not_complete_or_replay_call() {
    let fixture = Fixture::new("call_ping", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    assert!(response.error.is_none(), "{:?}", response.error);
    assert_eq!(fixture.marker_count("call-ping-ok"), 1);
    assert_eq!(fixture.marker_count("call"), 1);
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn provider_idle_ping_with_numeric_and_string_ids_is_answered() {
    let fixture = Fixture::new("idle_ping", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    // Wait for a protocol milestone before initiating another outbound request:
    // JSON-RPC messages from opposite directions may legitimately interleave.
    let deadline = Instant::now() + Duration::from_secs(2);
    while fixture.marker_count("ping-ok") + fixture.marker_count("ping-bad") < 3
        && Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    assert_eq!(fixture.marker_count("ping-ok"), 3);
    let second = fixture.list(&provider);
    assert!(second.error.is_none(), "{:?}", second.error);
    assert_eq!(fixture.marker_count("ping-bad"), 0);
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn unsolicited_window_allows_long_lived_idle_ping_but_still_rejects_bursts() {
    let mut window = UnsolicitedWindow::default();
    let start = Instant::now();
    // Low-frequency heartbeats must not accumulate toward a lifetime cap.
    for step in 0..(MCP_GATEWAY_MAX_IGNORED_NOTIFICATIONS as u64 * 4) {
        assert!(!window.exceeded(start + Duration::from_secs(step * 30)));
    }
    let burst = start + Duration::from_secs(5_000);
    for _ in 0..MCP_GATEWAY_MAX_IGNORED_NOTIFICATIONS {
        assert!(!window.exceeded(burst));
    }
    assert!(window.exceeded(burst));
    window.reset();
    assert!(!window.exceeded(burst));
}

#[test]
fn provider_request_id_rejects_unbounded_or_non_integer_ids() {
    assert_eq!(
        provider_request_id(&json!({"jsonrpc":"2.0","method":"ping","id":"123"})),
        Some(json!("123"))
    );
    for id in [
        json!("x".repeat(MCP_GATEWAY_MAX_PROVIDER_REQUEST_ID_BYTES + 1)),
        json!(1.5),
        Value::Null,
    ] {
        assert!(provider_request_id(&json!({"jsonrpc":"2.0","method":"ping","id":id})).is_none());
    }
}

#[test]
fn provider_notification_flood_is_bounded_and_reconnects_on_next_request() {
    let fixture = Fixture::new("notification_flood", 2);
    let provider = fixture.provider();

    let response = fixture.list(&provider);
    assert_eq!(
        response.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(
        response.error.as_ref().unwrap().code,
        "provider_notification_flood"
    );
    let retried = fixture.list(&provider);
    assert_eq!(
        retried.error.as_ref().unwrap().code,
        "provider_notification_flood"
    );
    assert_eq!(fixture.marker_count("start"), 2);
}

#[test]
fn crash_is_outcome_unknown_but_later_request_reconnects_without_replay() {
    let fixture = Fixture::new("crash", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let first = fixture.call(&provider);
    assert_eq!(
        first.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(first.error.as_ref().unwrap().code, "provider_eof");

    let recovered = fixture.list(&provider);
    assert!(recovered.error.is_none(), "{:?}", recovered.error);
    assert_eq!(
        fixture.provider().provider_instance_id,
        provider.provider_instance_id
    );
    assert_eq!(fixture.marker_count("start"), 2);
    assert_eq!(fixture.marker_count("initialize"), 2);
    assert_eq!(fixture.marker_count("call"), 1);
}

#[test]
fn initialization_failure_is_not_tool_dispatch_and_later_requests_retry_spawn() {
    for (scenario, code) in [
        ("init_crash", "provider_eof"),
        ("init_timeout", "provider_timeout"),
        ("init_missing_tools", "provider_initialize_invalid"),
    ] {
        let fixture = Fixture::with_provider_timeout(
            scenario,
            TEST_PARALLEL_TIMEOUT_FLOOR_SECS,
            Some(TEST_INTENTIONAL_TIMEOUT_SECS),
        );
        let provider = fixture.provider();
        let response = fixture.call(&provider);
        assert_eq!(
            response.dispatch_state,
            McpGatewayDispatchState::NotStarted,
            "{scenario}"
        );
        assert_eq!(response.error.as_ref().unwrap().code, code, "{scenario}");
        assert_eq!(fixture.marker_count("call"), 0, "{scenario}");
        assert_eq!(fixture.marker_count("start"), 1, "{scenario}");
        let (_, d) = checked_diagnostics(&fixture, &provider);
        assert_eq!(d.phase, McpGatewayProviderPhase::Failed, "{scenario}");
        assert_eq!(d.failure_stage.as_deref(), Some("initialize"), "{scenario}");
        assert_eq!(d.error_code.as_deref(), Some(code), "{scenario}");
        let retried = fixture.call(&provider);
        assert_eq!(
            retried.dispatch_state,
            McpGatewayDispatchState::NotStarted,
            "{scenario}"
        );
        assert_eq!(retried.error.as_ref().unwrap().code, code, "{scenario}");
        assert_eq!(fixture.marker_count("start"), 2, "{scenario}");
    }
}

#[test]
fn transient_initialization_failure_recovers_on_next_explicit_request() {
    let fixture = Fixture::new("init_crash_once", 2);
    let provider = fixture.provider();
    let first = fixture.list(&provider);
    assert_eq!(first.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(first.error.as_ref().unwrap().code, "provider_eof");

    let second = fixture.list(&provider);
    assert!(second.error.is_none(), "{:?}", second.error);
    assert_eq!(fixture.marker_count("start"), 2);
    assert_eq!(fixture.marker_count("initialize"), 2);
}

#[test]
fn reconnect_revalidates_schema_before_effectful_dispatch() {
    let fixture = Fixture::new("recover_schema_change", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());

    let first = fixture.call(&provider);
    assert_eq!(
        first.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(first.error.as_ref().unwrap().code, "provider_eof");
    assert_eq!(fixture.marker_count("call"), 1);

    let second = fixture.call(&provider);
    assert_eq!(second.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(
        second.error.as_ref().unwrap().code,
        "provider_schema_changed"
    );
    assert_eq!(fixture.marker_count("start"), 2);
    assert_eq!(
        fixture.marker_count("call"),
        1,
        "unknown call must not be replayed"
    );
}

#[test]
fn malformed_unknown_and_duplicate_responses_fail_closed() {
    for (scenario, code) in [
        ("malformed", "provider_malformed_json"),
        ("unknown_id", "provider_timeout"),
    ] {
        let fixture = Fixture::new(scenario, 2);
        let response = fixture.list(&fixture.provider());
        assert_eq!(response.error.as_ref().unwrap().code, code, "{scenario}");
        assert_eq!(
            response.dispatch_state,
            McpGatewayDispatchState::OutcomeUnknown
        );
    }

    let fixture = Fixture::new("duplicate_id", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    assert!(
        response.error.is_none(),
        "RMCP correlates and discards a late duplicate response: {response:?}"
    );
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);
    assert_eq!(fixture.marker_count("call"), 1);
}

#[test]
fn long_provider_description_is_listed_and_oversize_names_the_tool() {
    let listed = Fixture::new("long_description", 2);
    let response = listed.list(&listed.provider());
    assert!(response.error.is_none(), "{:?}", response.error);
    let Some(McpGatewayResponsePayload::Tools { tools }) = response.payload else {
        panic!("expected tools, got {:?}", response.payload);
    };
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "echo");
    assert_eq!(tools[0].description.as_deref().map(str::len), Some(20_000));

    let rejected = Fixture::new("bad_tools", 2);
    let response = rejected.list(&rejected.provider());
    let error = response.error.expect("oversize description is rejected");
    assert_eq!(error.code, "invalid_provider_tools");
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::Completed);
    assert!(error.message.contains("echo"), "{}", error.message);
    assert!(
        error
            .message
            .contains(&MCP_GATEWAY_DEFAULT_DESCRIPTION_BYTES.to_string()),
        "{}",
        error.message
    );
}

#[test]
fn description_limit_reload_is_operator_owned_and_preserves_provider_identity() {
    let fixture = Fixture::new("larger_description", 10);
    let provider = fixture.provider();
    let rejected = fixture.list(&provider);
    assert_eq!(
        rejected.error.as_ref().unwrap().code,
        "invalid_provider_tools"
    );
    assert!(rejected.error.as_ref().unwrap().message.contains("65536"));
    assert_eq!(fixture.marker_count("start"), 1);

    let mut config =
        replacement_config(&fixture, "fake", "Fake provider", "larger_description", 10);
    config.max_tool_description_bytes = 128 * 1024;
    let summary = fixture.manager.apply_config_candidate(&config).unwrap();
    assert_eq!(summary.preserved, 1);
    assert_eq!(summary.replaced, 0);
    assert_eq!(
        fixture.provider().provider_instance_id,
        provider.provider_instance_id
    );
    let admitted = fixture.list(&provider);
    assert!(admitted.error.is_none(), "{:?}", admitted.error);
    let Some(McpGatewayResponsePayload::Tools { tools }) = admitted.payload else {
        panic!("expected tools, got {:?}", admitted.payload);
    };
    assert_eq!(
        tools[0].description.as_deref().map(str::len),
        Some(96 * 1024)
    );
    assert_eq!(fixture.marker_count("start"), 1);
    assert!(fixture.call(&provider).error.is_none());
    assert_eq!(fixture.marker_count("call"), 1);

    config.max_tool_description_bytes = 8 * 1024;
    let summary = fixture.manager.apply_config_candidate(&config).unwrap();
    assert_eq!(summary.preserved, 1);
    let rejected_again = fixture.list(&provider);
    assert_eq!(
        rejected_again.error.as_ref().unwrap().code,
        "invalid_provider_tools"
    );
    let detail = &rejected_again.error.as_ref().unwrap().message;
    assert!(
        detail.contains("echo") && detail.contains("8192"),
        "{detail}"
    );
    assert_eq!(fixture.marker_count("start"), 1);
    let blocked_call = fixture.call(&provider);
    assert_eq!(
        blocked_call.dispatch_state,
        McpGatewayDispatchState::NotStarted
    );
    assert_eq!(blocked_call.error.unwrap().code, "invalid_provider_tools");
    assert_eq!(
        fixture.marker_count("call"),
        1,
        "policy reload must not replay an effect"
    );
}

#[test]
fn timeout_and_invalid_untrusted_outputs_are_bounded() {
    let timeout = Fixture::with_provider_timeout(
        "timeout",
        TEST_PARALLEL_TIMEOUT_FLOOR_SECS,
        Some(TEST_INTENTIONAL_TIMEOUT_SECS),
    );
    let provider = timeout.provider();
    assert!(timeout.list(&provider).error.is_none());
    let response = timeout.call(&provider);
    assert_eq!(response.error.as_ref().unwrap().code, "provider_timeout");
    assert_eq!(
        response.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    let recovered = timeout.list(&provider);
    assert!(recovered.error.is_none(), "{:?}", recovered.error);
    assert_eq!(timeout.marker_count("start"), 2);
    assert_eq!(timeout.marker_count("call"), 1);

    for (scenario, operation, code, state) in [
        (
            "bad_tools",
            "list",
            "invalid_provider_tools",
            McpGatewayDispatchState::Completed,
        ),
        (
            "oversized_message",
            "list",
            "provider_message_too_large",
            McpGatewayDispatchState::OutcomeUnknown,
        ),
        (
            "bad_result",
            "call",
            "unsupported_provider_content",
            McpGatewayDispatchState::OutcomeUnknown,
        ),
        (
            "unknown_content_result",
            "call",
            "invalid_provider_result",
            McpGatewayDispatchState::OutcomeUnknown,
        ),
        (
            "oversized_result",
            "call",
            "invalid_provider_result",
            McpGatewayDispatchState::OutcomeUnknown,
        ),
    ] {
        let fixture = Fixture::new(scenario, 2);
        let provider = fixture.provider();
        let response = if operation == "list" {
            fixture.list(&provider)
        } else {
            assert!(fixture.list(&provider).error.is_none());
            fixture.call(&provider)
        };
        assert_eq!(response.error.as_ref().unwrap().code, code, "{scenario}");
        assert_eq!(response.dispatch_state, state, "{scenario}");
        if operation == "call" {
            assert_eq!(fixture.marker_count("call"), 1, "{scenario}");
        }
    }
}

#[test]
fn correlated_invalid_result_does_not_retire_provider_instance() {
    let fixture = Fixture::new("bad_result", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());

    let response = fixture.call(&provider);
    assert_eq!(
        response.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(
        response.error.as_ref().unwrap().code,
        "unsupported_provider_content"
    );

    // The response was correlated, so the stdio session is still synchronized.
    // A V1 result-format rejection must not turn the configured provider into a
    // permanently stale instance or force a hidden respawn.
    assert!(fixture.list(&provider).error.is_none());
    assert_eq!(fixture.marker_count("start"), 1);
    assert_eq!(fixture.marker_count("initialize"), 1);
    assert_eq!(fixture.marker_count("call"), 1);
}

#[test]
fn provider_timeout_override_and_default_fallback_are_enforced() {
    let inherited = Fixture::new("slow", 2);
    let inherited_provider = inherited.provider();
    assert!(inherited.list(&inherited_provider).error.is_none());
    assert!(inherited.call(&inherited_provider).error.is_none());

    let overridden = Fixture::with_provider_timeout(
        "slow",
        TEST_PARALLEL_TIMEOUT_FLOOR_SECS,
        Some(TEST_INTENTIONAL_TIMEOUT_SECS),
    );
    let overridden_provider = overridden.provider();
    assert!(overridden.list(&overridden_provider).error.is_none());
    let response = overridden.call(&overridden_provider);
    assert_eq!(
        response.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(response.error.as_ref().unwrap().code, "provider_timeout");
}

#[test]
fn correlated_jsonrpc_error_has_unknown_effect_without_retry() {
    let fixture = Fixture::new("rpc_error", 2);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let response = fixture.call(&provider);
    assert_eq!(
        response.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(response.error.as_ref().unwrap().code, "provider_rpc_error");
    assert_eq!(fixture.marker_count("call"), 1);
}

#[test]
fn stale_provider_instance_fails_without_starting_child() {
    let fixture = Fixture::new("normal", 2);
    let mut provider = fixture.provider();
    provider.provider_instance_id = "stale".to_string();
    let response = fixture.list(&provider);
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(response.error.as_ref().unwrap().code, "stale_provider");
    assert_eq!(fixture.marker_count("start"), 0);
}

#[test]
fn embedded_text_and_blob_resources_are_preserved_and_capability_gated() {
    for (scenario, expected_uri, expected_mime, expected_payload) in [
        (
            "embedded_resource",
            "https://github.com/example/repo/blob/main/README.md",
            "text/plain",
            "embedded repository file contents",
        ),
        (
            "embedded_blob",
            "https://github.com/example/repo/blob/main/archive.bin",
            "application/octet-stream",
            "YmluYXJ5IHBheWxvYWQ=",
        ),
    ] {
        let fixture = Fixture::new(scenario, 3);
        let provider = fixture.provider();
        assert!(fixture.list(&provider).error.is_none());
        let response = fixture.call_with_embedded_resources(&provider, true);
        let Some(McpGatewayResponsePayload::ToolResult { result }) = response.payload else {
            panic!("{scenario} result missing: {:?}", response.error);
        };
        let [McpGatewayContent::EmbeddedResource { resource, .. }] = result.content.as_slice()
        else {
            panic!("{scenario} resource block missing: {:?}", result.content);
        };
        match resource {
            webcodex_core::mcp_gateway::McpGatewayResourceContents::Text(value) => {
                assert_eq!(value.uri, expected_uri);
                assert_eq!(value.mime_type.as_deref(), Some(expected_mime));
                assert_eq!(value.text, expected_payload);
            }
            webcodex_core::mcp_gateway::McpGatewayResourceContents::Blob(value) => {
                assert_eq!(value.uri, expected_uri);
                assert_eq!(value.mime_type.as_deref(), Some(expected_mime));
                assert_eq!(value.blob, expected_payload);
            }
        }
        assert_eq!(response.dispatch_state, McpGatewayDispatchState::Completed);
    }

    let fixture = Fixture::new("embedded_resource", 3);
    let provider = fixture.provider();
    assert!(fixture.list(&provider).error.is_none());
    let rejected = fixture.call_with_embedded_resources(&provider, false);
    assert_eq!(
        rejected.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(
        rejected.error.as_ref().unwrap().code,
        "unsupported_provider_content"
    );
    assert!(
        fixture.list(&provider).error.is_none(),
        "correlated unsupported content must not retire the connection"
    );
    assert_eq!(fixture.marker_count("call"), 1);
    assert_eq!(fixture.marker_count("start"), 1);
}

#[test]
fn tools_list_pagination_is_followed_and_bounded() {
    let fixture = Fixture::new("paginated_list", 3);
    let response = fixture.list(&fixture.provider());
    assert!(response.error.is_none(), "{:?}", response.error);
    let Some(McpGatewayResponsePayload::Tools { tools }) = response.payload else {
        panic!("paginated tools missing");
    };
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "echo");
    assert_eq!(fixture.marker_count("start"), 1);

    let looped = Fixture::new("pagination_loop", 3);
    let response = looped.list(&looped.provider());
    assert_eq!(
        response.error.as_ref().unwrap().code,
        "provider_pagination_limit"
    );
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::Completed);
}
#[test]
fn provider_diagnostics_report_negotiated_protocol_without_stderr() {
    let fixture = Fixture::new("stderr_redaction", 3);
    let provider = fixture.provider();
    let listed = fixture.list(&provider);
    assert!(listed.error.is_none(), "{:?}", listed.error);
    let response = fixture.status(&provider);
    let Some(McpGatewayResponsePayload::ProviderStatus {
        state: McpGatewayProviderState::Healthy,
        diagnostics: Some(diagnostics),
    }) = response.payload
    else {
        panic!("provider diagnostics missing: {response:?}");
    };
    assert_eq!(diagnostics.phase, McpGatewayProviderPhase::Ready);
    assert!(diagnostics.process_alive);
    assert!(diagnostics.transport_connected);
    assert!(diagnostics.protocol_initialized);
    assert!(diagnostics.tools_discovered);
    assert!(diagnostics.negotiated_protocol_version.is_some());
    assert!(diagnostics.stderr_tail.is_none());
    let wire = serde_json::to_string(&diagnostics).unwrap();
    assert!(!wire.contains("stderr_tail"));
    assert!(!wire.contains("fixture-secret-token"));
    assert!(!wire.contains("r2-synthetic-header-canary"));
    assert!(!wire.contains("Authorization:"));
}

#[test]
fn provider_stderr_drain_retains_only_counts() {
    let mut synthetic =
        b"token=a token=b\nAuthorization: Bearer synthetic-header\nunknown-secret\n".to_vec();
    synthetic.extend(std::iter::repeat_n(b'x', 32 * 1024));
    synthetic.extend_from_slice(&[0xff, b'\n', 0x1b, b'\n']);
    let expected = (synthetic.len() as u64, 5, false);
    assert_eq!(
        drain_provider_stderr(std::io::Cursor::new(synthetic)),
        expected
    );
}
#[test]
fn provider_failure_stage_distinguishes_context_not_error_code() {
    use McpGatewayProviderPhase as Phase;
    for (phase, stage) in [
        (Phase::Configured, "spawn"),
        (Phase::Spawning, "spawn"),
        (Phase::Spawned, "spawn"),
        (Phase::Initializing, "initialize"),
        (Phase::Initialized, "idle"),
        (Phase::Listing, "tools_list"),
        (Phase::Ready, "idle"),
        (Phase::Calling, "tools_call"),
    ] {
        assert_eq!(ProviderFailureStage::during(phase).as_str(), stage);
    }
    // An identical EOF/timeout/invalid result must not infer a stage from code.
    for stage in [
        ProviderFailureStage::Initialize,
        ProviderFailureStage::ToolsList,
        ProviderFailureStage::ToolsCall,
        ProviderFailureStage::Idle,
    ] {
        for code in [
            "provider_eof",
            "provider_timeout",
            "provider_malformed_json",
        ] {
            let mut d = McpGatewayProviderDiagnostics {
                phase: Phase::Ready,
                process_alive: true,
                transport_connected: true,
                protocol_initialized: true,
                tools_discovered: true,
                connection_generation: Some(1),
                ..Default::default()
            };
            apply_failure(&mut d, stage, code, true);
            assert_eq!(d.failure_stage.as_deref(), Some(stage.as_str()));
            assert_eq!(d.error_code.as_deref(), Some(code));
            assert_eq!(d.phase, Phase::Failed);
            assert!(!d.transport_connected && !d.protocol_initialized && !d.tools_discovered);
        }
    }
}
#[test]
fn e05_initialize_guard_consumes_only_exact_response_id() {
    let pending = Mutex::new(Some(serde_json::from_value::<RequestId>(json!(7)).unwrap()));
    for unrelated in [
        json!({"jsonrpc":"2.0","id":8,"result":{"protocolVersion":"2099-01-01"}}),
        json!({"jsonrpc":"2.0","id":"7","result":{"protocolVersion":"2099-01-01"}}),
        json!({"jsonrpc":"2.0","id":7,"method":"ping"}),
    ] {
        assert!(validate_initialize_response_version(&unrelated, &pending).is_ok());
        assert!(pending.lock().unwrap().is_some());
    }
    let unsupported = json!({"jsonrpc":"2.0","id":7,"result":{"protocolVersion":"2026-07-28"}});
    assert!(matches!(
        validate_initialize_response_version(&unsupported, &pending),
        Err(ReaderFault::UnsupportedProtocolVersion)
    ));
    assert!(pending.lock().unwrap().is_none());
    let valid = Mutex::new(Some(serde_json::from_value::<RequestId>(json!(7)).unwrap()));
    let response = json!({"jsonrpc":"2.0","id":7,"result":{"protocolVersion":"2025-11-25"}});
    assert!(validate_initialize_response_version(&response, &valid).is_ok());
    assert!(valid.lock().unwrap().is_none());
    assert!(validate_initialize_response_version(&unsupported, &valid).is_ok());
}

#[test]
fn e05_non_initialize_result_version_is_not_a_handshake() {
    for scenario in ["e05_list_version_extension", "e05_call_version_extension"] {
        let fixture = Fixture::new(scenario, 3);
        let provider = fixture.provider();
        let listed = fixture.list(&provider);
        assert!(listed.error.is_none(), "{scenario}: {listed:?}");
        let called = fixture.call(&provider);
        assert!(called.error.is_none(), "{scenario}: {called:?}");
        assert_eq!(called.dispatch_state, McpGatewayDispatchState::Completed);
        if scenario == "e05_call_version_extension" {
            let Some(McpGatewayResponsePayload::ToolResult { result }) = called.payload else {
                panic!("missing call result");
            };
            assert_eq!(
                result.structured_content,
                Some(json!({"protocolVersion":"business-version"}))
            );
            assert!(!result.is_error);
        }
        assert_eq!(fixture.marker_count("initialize"), 1);
        assert_eq!(fixture.marker_count("initialized"), 1);
        assert_eq!(fixture.marker_count("call"), 1);
        assert_eq!(fixture.marker_count("start"), 1);
    }
}

#[test]
fn e05_supported_initialize_versions_list_and_call() {
    for (scenario, version) in [
        ("legacy_protocol", "2025-03-26"),
        ("normal", "2025-06-18"),
        ("e05_latest_protocol", "2025-11-25"),
    ] {
        let fixture = Fixture::new(scenario, 3);
        let provider = fixture.provider();
        assert!(fixture.list(&provider).error.is_none(), "{scenario}");
        let called = fixture.call(&provider);
        assert!(called.error.is_none(), "{scenario}: {called:?}");
        let status = fixture.status(&provider);
        let Some(McpGatewayResponsePayload::ProviderStatus {
            state: McpGatewayProviderState::Healthy,
            diagnostics: Some(diagnostics),
        }) = status.payload
        else {
            panic!("{scenario}: {status:?}");
        };
        assert_eq!(
            diagnostics.negotiated_protocol_version.as_deref(),
            Some(version)
        );
        assert_eq!(fixture.marker_count("initialize"), 1);
        assert_eq!(fixture.marker_count("initialized"), 1);
        assert_eq!(fixture.marker_count("call"), 1);
    }
}

#[test]
fn protocol_version_compatibility_matrix_accepts_legacy_and_rejects_unknown() {
    let legacy = Fixture::new("legacy_protocol", 3);
    let legacy_provider = legacy.provider();
    let listed = legacy.list(&legacy_provider);
    assert!(
        listed.error.is_none(),
        "legacy protocol rejected: {listed:?}"
    );
    let status = legacy.status(&legacy_provider);
    let Some(McpGatewayResponsePayload::ProviderStatus {
        state: McpGatewayProviderState::Healthy,
        diagnostics: Some(diagnostics),
    }) = status.payload
    else {
        panic!("legacy provider diagnostics missing: {status:?}");
    };
    assert_eq!(
        diagnostics.negotiated_protocol_version.as_deref(),
        Some("2025-03-26")
    );
    assert!(diagnostics.protocol_initialized);
    assert!(diagnostics.tools_discovered);
    assert_eq!(legacy.marker_count("initialize"), 1);
    assert_eq!(legacy.marker_count("initialized"), 1);

    for (scenario, protocol_version) in [
        ("unsupported_protocol", "2099-01-01"),
        ("no_initialize_protocol", "2026-07-28"),
    ] {
        let unknown = Fixture::new(scenario, 3);
        let unknown_provider = unknown.provider();
        let rejected = unknown.list(&unknown_provider);
        assert_eq!(
            rejected.dispatch_state,
            McpGatewayDispatchState::NotStarted,
            "{scenario}"
        );
        assert_eq!(
            rejected.error.as_ref().unwrap().code,
            "provider_protocol_version_unsupported",
            "{scenario}"
        );
        assert_eq!(unknown.marker_count("initialize"), 1, "{scenario}");
        assert_eq!(
            unknown.marker_count("initialized"),
            0,
            "unsupported version {protocol_version} must be rejected before initialized"
        );
        assert_eq!(unknown.marker_count("list"), 0, "{scenario}");
        let status = unknown.status(&unknown_provider);
        let Some(McpGatewayResponsePayload::ProviderStatus {
            state: McpGatewayProviderState::ConnectionRetired,
            diagnostics: Some(diagnostics),
        }) = status.payload
        else {
            panic!("unsupported protocol diagnostics missing: {status:?}");
        };
        assert_eq!(diagnostics.failure_stage.as_deref(), Some("initialize"));
        assert_eq!(
            diagnostics.error_code.as_deref(),
            Some("provider_protocol_version_unsupported")
        );
        assert!(!diagnostics.protocol_initialized);
        assert!(!diagnostics.tools_discovered);
    }
}

#[test]
fn stdio_provider_shutdown_and_reload_inside_tokio_runtime_do_not_panic() {
    let fixture_reload = Fixture::new("normal", 5);
    let reload_provider = fixture_reload.provider();
    let listed = fixture_reload.list(&reload_provider);
    assert!(listed.error.is_none(), "{listed:?}");

    let fixture_shutdown = Fixture::new("normal", 5);
    let shutdown_provider = fixture_shutdown.provider();
    let listed = fixture_shutdown.list(&shutdown_provider);
    assert!(listed.error.is_none(), "{listed:?}");

    // Mirror Runner signal/SCM shutdown and Unix SIGHUP reload executing inside
    // an outer Tokio `block_on` context with live STDIO provider sessions.
    let outer_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    outer_rt.block_on(async {
        fixture_reload
            .manager
            .apply_config_candidate(&McpGatewayConfig {
                request_timeout_secs: 5,
                max_tool_description_bytes: 64 * 1024,
                providers: Vec::new(),
            })
            .expect("STDIO config reload inside Tokio runtime must succeed");
        fixture_shutdown.manager.shutdown();
    });
    assert!(fixture_reload.manager.provider_inventory().is_empty());
    let status = fixture_shutdown.status(&shutdown_provider);
    assert!(
        status.error.as_ref().map(|err| err.code.as_str()) == Some("runner_stopping"),
        "post-shutdown status should report runner_stopping: {status:?}"
    );
}
