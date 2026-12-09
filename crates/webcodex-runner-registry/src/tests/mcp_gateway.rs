use super::*;

#[path = "mcp_gateway/validated_results.rs"]
mod validated_results;
use crate::mcp_gateway::{
    McpGatewayDispatchState, McpGatewayProvider, McpGatewayRequest, McpGatewayResponse,
    McpGatewayResponsePayload,
};
use crate::runner_protocol::{
    RunnerPolicySummary, RunnerPollRequest, RunnerRegisterRequest, RunnerResultPayload,
    RunnerResultRequest,
};

fn bridge_provider(provider_instance_id: &str) -> McpGatewayProvider {
    McpGatewayProvider {
        provider_id: "provider".to_string(),
        provider_instance_id: provider_instance_id.to_string(),
        name: "Provider".to_string(),
    }
}

async fn register_bridge_runner(registry: &RunnerRegistry) {
    registry
        .register(RunnerRegisterRequest {
            owner: Some("alice".to_string()),
            policy: Some(RunnerPolicySummary {
                mcp_gateway_providers: Some(vec![bridge_provider("provider-instance")]),
                ..Default::default()
            }),
            ..runner_registration_request(
                "bridge-runner".to_string(),
                "bridge-instance".to_string(),
                crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
                crate::test_support::current_runner_capabilities(RunnerCapabilities::default()),
            )
        })
        .await
        .unwrap();
}

fn list_request(provider_instance_id: &str) -> McpGatewayRequest {
    McpGatewayRequest::ToolsList {
        provider_id: "provider".to_string(),
        provider_instance_id: provider_instance_id.to_string(),
    }
}

fn bridge_registration(
    client_id: &str,
    runner_instance_id: &str,
    providers: Option<Vec<McpGatewayProvider>>,
) -> RunnerRegisterRequest {
    current_runner_registration(RunnerRegisterRequest {
        owner: Some("alice".to_string()),
        policy: providers.map(|providers| RunnerPolicySummary {
            mcp_gateway_providers: Some(providers),
            ..Default::default()
        }),
        ..runner_registration_request(
            client_id.to_string(),
            runner_instance_id.to_string(),
            crate::runner_protocol::RUNNER_PROTOCOL_GENERATION_V2,
            RunnerCapabilities::default(),
        )
    })
}

#[tokio::test]
async fn bridge_registration_inventory_is_bounded_and_exact() {
    let registry = RunnerRegistry::default();
    registry
        .register(bridge_registration(
            "valid-bridge-runner",
            "valid-instance",
            Some(vec![bridge_provider("provider-instance")]),
        ))
        .await
        .unwrap();
    let view = registry
        .get_runner_view("valid-bridge-runner")
        .await
        .unwrap();
    assert_eq!(
        view.policy
            .as_ref()
            .and_then(|policy| policy.mcp_gateway_providers.as_ref())
            .unwrap(),
        &vec![bridge_provider("provider-instance")]
    );

    for (name, providers) in [
        (
            "duplicate-id",
            vec![
                bridge_provider("provider-instance-a"),
                McpGatewayProvider {
                    provider_id: "provider".to_string(),
                    provider_instance_id: "provider-instance-b".to_string(),
                    name: "Provider B".to_string(),
                },
            ],
        ),
        (
            "duplicate-instance",
            vec![
                bridge_provider("provider-instance"),
                McpGatewayProvider {
                    provider_id: "provider-b".to_string(),
                    provider_instance_id: "provider-instance".to_string(),
                    name: "Provider B".to_string(),
                },
            ],
        ),
    ] {
        assert!(registry
            .register(bridge_registration(
                name,
                &format!("{name}-instance"),
                Some(providers),
            ))
            .await
            .unwrap_err()
            .contains("invalid MCP gateway provider inventory"));
    }

    let excessive = (0..=crate::mcp_gateway::MCP_GATEWAY_MAX_PROVIDERS)
        .map(|index| McpGatewayProvider {
            provider_id: format!("provider-{index}"),
            provider_instance_id: format!("instance-{index}"),
            name: format!("Provider {index}"),
        })
        .collect();
    assert!(registry
        .register(bridge_registration(
            "excessive",
            "excessive-instance",
            Some(excessive),
        ))
        .await
        .is_err());
    assert!(registry
        .register(bridge_registration(
            "malformed",
            "malformed-instance",
            Some(vec![McpGatewayProvider {
                provider_id: "Bad Provider".to_string(),
                provider_instance_id: "instance".to_string(),
                name: "Bad".to_string(),
            }]),
        ))
        .await
        .is_err());
    registry
        .register(bridge_registration(
            "no-gateway-inventory",
            "no-gateway-inventory-instance",
            None,
        ))
        .await
        .expect(
            "Runner without gateway inventory remains valid but cannot receive gateway requests",
        );
}

#[tokio::test]
async fn bridge_enqueue_rechecks_owner_and_exact_runner_instance() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;

    let bob = auth_context(Some("bob"), false);
    assert!(registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            list_request("provider-instance"),
            Some(&bob),
            "bob".to_string(),
        )
        .await
        .unwrap_err()
        .contains("unavailable"));

    let alice = auth_context(Some("alice"), false);
    assert!(registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "stale-instance",
            list_request("provider-instance"),
            Some(&alice),
            "alice".to_string(),
        )
        .await
        .unwrap_err()
        .contains("stale Runner"));

    assert!(registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            list_request("stale-provider-instance"),
            Some(&alice),
            "alice".to_string(),
        )
        .await
        .unwrap_err()
        .contains("stale provider"));

    let inner = registry.inner.lock().await;
    assert!(inner.pending_by_id.is_empty());
    assert!(inner.mcp_gateway_waiters.is_empty());
}

#[tokio::test]
async fn e05_runner_and_project_grant_partitions_at_admission() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let mut project_a = auth_context(Some("alice"), false);
    project_a.group = Some(RunnerAccessGroup::ProjectGrant("fixture-a".into()));
    let mut project_b = project_a.clone();
    project_b.group = Some(RunnerAccessGroup::ProjectGrant("fixture-b".into()));
    let alice = auth_context(Some("alice"), false);
    let bob = auth_context(Some("bob"), false);
    registry
        .register_with_auth(
            bridge_registration(
                "project-runner",
                "project-instance",
                Some(vec![bridge_provider("project-provider")]),
            ),
            Some(&project_a),
        )
        .await
        .unwrap();
    for (access, client, instance, provider) in [
        (
            &project_a,
            "bridge-runner",
            "bridge-instance",
            "provider-instance",
        ),
        (
            &project_b,
            "project-runner",
            "project-instance",
            "project-provider",
        ),
        (
            &alice,
            "project-runner",
            "project-instance",
            "project-provider",
        ),
        (
            &bob,
            "bridge-runner",
            "bridge-instance",
            "provider-instance",
        ),
    ] {
        assert!(registry
            .enqueue_mcp_gateway(
                client,
                instance,
                list_request(provider),
                Some(access),
                "fixture".into()
            )
            .await
            .is_err());
    }
    assert!(registry.inner.lock().await.pending_by_id.is_empty());
    let (_id, _receiver) = registry
        .enqueue_mcp_gateway(
            "project-runner",
            "project-instance",
            list_request("project-provider"),
            Some(&project_a),
            "fixture".into(),
        )
        .await
        .unwrap();
    let polled = registry
        .poll(RunnerPollRequest {
            client_id: "project-runner".into(),
            runner_instance_id: "project-instance".into(),
        })
        .await
        .unwrap();
    assert!(polled.is_some(), "the registry partition itself is reachable by its matching group; root scope remains separate");
}

#[tokio::test]
async fn e05_queued_owner_revocation_probe() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let alice = auth_context(Some("alice"), false);
    let (_id, receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            list_request("provider-instance"),
            Some(&alice),
            "fixture".into(),
        )
        .await
        .unwrap();
    // Synthetic bootstrap-authorized same-instance registration changes the
    // owner while preserving the Runner/provider identity. No real credential.
    let bootstrap = auth_context(None, true);
    let mut registration = bridge_registration(
        "bridge-runner",
        "bridge-instance",
        Some(vec![bridge_provider("provider-instance")]),
    );
    registration.owner = Some("bob".into());
    registry
        .register_with_auth(registration, Some(&bootstrap))
        .await
        .unwrap();
    assert!(registry
        .assert_runner_access(Some(&alice), "bridge-runner")
        .await
        .is_err());
    let polled = registry
        .poll(RunnerPollRequest {
            client_id: "bridge-runner".into(),
            runner_instance_id: "bridge-instance".into(),
        })
        .await
        .unwrap();
    assert!(
        polled.is_none(),
        "queued work must not dispatch after the initiating owner's Runner access is lost"
    );
    let response = receiver.await.unwrap();
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
}

#[tokio::test]
async fn e05_queued_effect_revocation_does_not_block_new_owner_or_replay() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let alice = auth_context(Some("alice"), false);
    let bob = auth_context(Some("bob"), false);
    let operation = McpGatewayRequest::ToolsCall {
        provider_id: "provider".into(),
        provider_instance_id: "provider-instance".into(),
        name: "echo".into(),
        arguments: serde_json::json!({}),
        expected_schema: crate::mcp_gateway::McpGatewaySchemaObservation {
            input_schema: serde_json::json!({"type":"object"}),
            output_schema: None,
            annotations: None,
        },
        allow_resource_links: false,
        allow_embedded_resources: false,
    };
    let (old_id, old_receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            operation.clone(),
            Some(&alice),
            "fixture".into(),
        )
        .await
        .unwrap();
    let bootstrap = auth_context(None, true);
    let mut registration = bridge_registration(
        "bridge-runner",
        "bridge-instance",
        Some(vec![bridge_provider("provider-instance")]),
    );
    registration.owner = Some("bob".into());
    registry
        .register_with_auth(registration, Some(&bootstrap))
        .await
        .unwrap();
    let (new_id, _new_receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            operation,
            Some(&bob),
            "fixture".into(),
        )
        .await
        .unwrap();
    let poll = || RunnerPollRequest {
        client_id: "bridge-runner".into(),
        runner_instance_id: "bridge-instance".into(),
    };
    let delivered = registry
        .poll(poll())
        .await
        .unwrap()
        .expect("new owner work remains deliverable");
    assert_eq!(delivered.request_id, new_id);
    assert_ne!(delivered.request_id, old_id);
    let rejected = old_receiver.await.unwrap();
    assert_eq!(rejected.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(rejected.error.unwrap().code, "stale_runner");
    assert!(registry.poll(poll()).await.unwrap().is_none());
    assert!(!registry
        .inner
        .lock()
        .await
        .pending_by_id
        .contains_key(&old_id));
}

#[tokio::test]
async fn bridge_dequeue_rechecks_exact_runner_instance_after_replacement() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let alice = auth_context(Some("alice"), false);
    let (_request_id, receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            list_request("provider-instance"),
            Some(&alice),
            "test".to_string(),
        )
        .await
        .unwrap();

    // Simulate the narrow invariant violation between admission and dequeue.
    // Normal replacement registration already drains synchronous requests, but
    // dequeue itself must carry the exact process fence rather than relying on
    // that separate lifecycle path forever.
    {
        let mut inner = registry.inner.lock().await;
        inner
            .runners
            .get_mut("bridge-runner")
            .unwrap()
            .runner_instance_id = "replacement-instance".to_string();
    }
    let polled = registry
        .poll(RunnerPollRequest {
            client_id: "bridge-runner".to_string(),
            runner_instance_id: "replacement-instance".to_string(),
        })
        .await
        .unwrap();
    assert!(
        polled.is_none(),
        "replacement Runner must not receive stale bridge work"
    );
    let response = receiver.await.unwrap();
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(response.error.as_ref().unwrap().code, "stale_runner");
}

#[tokio::test]
async fn bridge_dequeue_rejects_missing_exact_target_fence() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let alice = auth_context(Some("alice"), false);
    let (request_id, mut receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            list_request("provider-instance"),
            Some(&alice),
            "test".to_string(),
        )
        .await
        .unwrap();

    // Dequeue must fail closed even if admission's exact target fence is lost.
    {
        let mut inner = registry.inner.lock().await;
        let pending = inner.pending_by_id.get_mut(&request_id).unwrap();
        pending.dispatch_fence = crate::dispatch_fence::PendingDispatchFence::Unfenced;
    }
    let polled = registry
        .poll(RunnerPollRequest {
            client_id: "bridge-runner".to_string(),
            runner_instance_id: "bridge-instance".to_string(),
        })
        .await
        .unwrap();
    assert!(
        polled.is_none(),
        "unfenced bridge work must not be dispatched"
    );
    let response = receiver.try_recv().unwrap();
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(response.error.as_ref().unwrap().code, "stale_provider");
    let inner = registry.inner.lock().await;
    assert!(!inner.pending_by_id.contains_key(&request_id));
    assert!(!inner.mcp_gateway_waiters.contains_key(&request_id));
}

#[tokio::test]
async fn bridge_admission_rejects_missing_or_mismatched_fences_before_queue_mutation() {
    use crate::dispatch_fence::{
        McpGatewayDispatchFence, PendingDispatchFence, ProjectDispatchFence,
    };
    use crate::requests::{
        enqueue_pending_request_locked, enqueue_pending_request_with_fence_locked,
    };

    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let alice = auth_context(Some("alice"), false);
    let (id, _receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            list_request("provider-instance"),
            Some(&alice),
            "test".into(),
        )
        .await
        .unwrap();
    let mut inner = registry.inner.lock().await;
    let request = inner.pending_by_id[&id].request.clone();
    let queue_before = inner.queues_by_runner["bridge-runner"].clone();
    let pending_before = inner.pending_by_id.len();

    let mut missing = request.clone();
    missing.request_id = "missing-fence".into();
    assert!(enqueue_pending_request_locked(
        registry.telemetry.as_ref(),
        &mut inner,
        "bridge-runner",
        missing.request_id.clone(),
        missing,
        None,
        None,
    )
    .is_err());

    for (index, fence) in [
        PendingDispatchFence::RunnerConfig {
            runner_instance_id: "bridge-instance".into(),
        },
        PendingDispatchFence::RunnerInstruction {
            runner_instance_id: "bridge-instance".into(),
        },
        PendingDispatchFence::SshResource {
            runner_instance_id: "bridge-instance".into(),
        },
        PendingDispatchFence::Skill {
            runner_instance_id: "bridge-instance".into(),
        },
        PendingDispatchFence::Project(ProjectDispatchFence {
            owner: None,
            project_id: "project".into(),
            cwd: "/project".into(),
            runner_instance_id: Some("bridge-instance".into()),
        }),
        PendingDispatchFence::McpGateway(McpGatewayDispatchFence {
            runner_instance_id: "bridge-instance".into(),
            provider_id: "wrong-provider".into(),
            provider_instance_id: "provider-instance".into(),
            access: Some(auth_context(Some("alice"), false)),
        }),
        PendingDispatchFence::McpGateway(McpGatewayDispatchFence {
            runner_instance_id: String::new(),
            provider_id: "demo".into(),
            provider_instance_id: "provider-instance".into(),
            access: Some(auth_context(Some("alice"), false)),
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let mut mismatched = request.clone();
        mismatched.request_id = format!("mismatched-fence-{index}");
        assert!(enqueue_pending_request_with_fence_locked(
            registry.telemetry.as_ref(),
            &mut inner,
            "bridge-runner",
            mismatched.request_id.clone(),
            mismatched,
            None,
            None,
            fence,
        )
        .is_err());
        assert_eq!(inner.pending_by_id.len(), pending_before);
        assert_eq!(inner.queues_by_runner["bridge-runner"], queue_before);
    }
    assert_eq!(inner.pending_by_id.len(), pending_before);
    assert_eq!(inner.queues_by_runner["bridge-runner"], queue_before);
}

#[tokio::test]
async fn same_instance_registration_can_refresh_mcp_inventory() {
    let registry = RunnerRegistry::default();
    registry
        .register(bridge_registration(
            "bridge-refresh",
            "bridge-instance",
            Some(vec![bridge_provider("provider-instance")]),
        ))
        .await
        .unwrap();
    registry
        .register(bridge_registration(
            "bridge-refresh",
            "bridge-instance",
            Some(vec![bridge_provider("replacement-provider-instance")]),
        ))
        .await
        .unwrap();

    let view = registry.get_runner_view("bridge-refresh").await.unwrap();
    assert_eq!(
        view.policy.unwrap().mcp_gateway_providers.unwrap()[0].provider_instance_id,
        "replacement-provider-instance"
    );
}

#[tokio::test]
async fn invalid_runtime_mcp_inventory_is_rejected_without_mutating_authority() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let duplicate = vec![
        bridge_provider("instance-a"),
        McpGatewayProvider {
            provider_id: "provider".to_string(),
            provider_instance_id: "instance-b".to_string(),
            name: "Duplicate".to_string(),
        },
    ];
    assert!(registry
        .update_runtime_metadata(
            "bridge-runner",
            "bridge-instance",
            None,
            None,
            None,
            Some(duplicate),
        )
        .await
        .unwrap_err()
        .contains("invalid MCP gateway provider inventory"));
    let view = registry.get_runner_view("bridge-runner").await.unwrap();
    assert_eq!(
        view.policy.unwrap().mcp_gateway_providers.unwrap()[0].provider_instance_id,
        "provider-instance"
    );
}

#[tokio::test]
async fn bridge_dequeue_rechecks_exact_provider_instance_after_inventory_change() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let alice = auth_context(Some("alice"), false);
    let (_request_id, receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            list_request("provider-instance"),
            Some(&alice),
            "test".to_string(),
        )
        .await
        .unwrap();

    registry
        .update_runtime_metadata(
            "bridge-runner",
            "bridge-instance",
            None,
            None,
            None,
            Some(vec![bridge_provider("replacement-provider-instance")]),
        )
        .await
        .unwrap();
    let polled = registry
        .poll(RunnerPollRequest {
            client_id: "bridge-runner".to_string(),
            runner_instance_id: "bridge-instance".to_string(),
        })
        .await
        .unwrap();
    assert!(
        polled.is_none(),
        "changed provider lease must not receive stale work"
    );
    let response = receiver.await.unwrap();
    assert_eq!(response.dispatch_state, McpGatewayDispatchState::NotStarted);
    assert_eq!(response.error.as_ref().unwrap().code, "stale_provider");
}

#[tokio::test]
async fn dispatched_bridge_disconnect_is_outcome_unknown_and_not_replayed() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let alice = auth_context(Some("alice"), false);
    let (request_id, receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            McpGatewayRequest::ToolsCall {
                provider_id: "provider".to_string(),
                provider_instance_id: "provider-instance".to_string(),
                name: "effect".to_string(),
                arguments: serde_json::json!({}),
                expected_schema: crate::mcp_gateway::McpGatewaySchemaObservation {
                    input_schema: serde_json::json!({"type": "object"}),
                    output_schema: None,
                    annotations: None,
                },
                allow_resource_links: false,
                allow_embedded_resources: false,
            },
            Some(&alice),
            "test".to_string(),
        )
        .await
        .unwrap();
    let request = registry
        .poll(RunnerPollRequest {
            client_id: "bridge-runner".to_string(),
            runner_instance_id: "bridge-instance".to_string(),
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.request_id, request_id);
    assert!(request.mcp_gateway.is_some());

    registry
        .reconcile_disconnect("bridge-runner", "bridge-instance")
        .await;
    let response = receiver.await.unwrap();
    assert_eq!(
        response.dispatch_state,
        McpGatewayDispatchState::OutcomeUnknown
    );
    assert_eq!(response.error.as_ref().unwrap().code, "runner_unavailable");

    let inner = registry.inner.lock().await;
    assert!(inner.pending_by_id.is_empty());
    assert!(inner.mcp_gateway_waiters.is_empty());
    assert!(inner
        .queues_by_runner
        .get("bridge-runner")
        .is_none_or(|queue| queue.is_empty()));
}

#[tokio::test]
async fn typed_bridge_result_is_correlated_once() {
    let registry = RunnerRegistry::default();
    register_bridge_runner(&registry).await;
    let alice = auth_context(Some("alice"), false);
    let (request_id, receiver) = registry
        .enqueue_mcp_gateway(
            "bridge-runner",
            "bridge-instance",
            list_request("provider-instance"),
            Some(&alice),
            "test".to_string(),
        )
        .await
        .unwrap();
    registry
        .poll(RunnerPollRequest {
            client_id: "bridge-runner".to_string(),
            runner_instance_id: "bridge-instance".to_string(),
        })
        .await
        .unwrap()
        .unwrap();
    let payload = RunnerResultPayload {
        result: RunnerResultRequest {
            client_id: "bridge-runner".to_string(),
            runner_instance_id: "bridge-instance".to_string(),
            request_id: request_id.clone(),
            exit_code: None,
            stdout: None,
            stderr: None,
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: None,
            error: None,
        },
        command_execution_state: None,
        mcp_gateway: Some(McpGatewayResponse::success(
            McpGatewayResponsePayload::Tools { tools: Vec::new() },
        )),
        plugin_gateway: None,
        coding_agent: None,
    };
    registry.complete(payload.clone()).await.unwrap();
    let response = receiver.await.unwrap();
    assert!(matches!(
        response.payload,
        Some(McpGatewayResponsePayload::Tools { .. })
    ));
    assert!(registry
        .complete(payload)
        .await
        .unwrap_err()
        .contains("unknown"));
}
