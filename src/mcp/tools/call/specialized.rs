//! Existing heterogeneous gateway paths, each retaining its own governance and audit.
use super::*;

pub(super) async fn local_mcp(
    context: &CallContext<'_>,
    diagnostics: &mut CallDiagnostics<'_>,
    call: ParsedCall,
) -> McpOutcome {
    let runtime = context.runtime;
    let auth = context.auth;
    let stateless_2026 = context.stateless_2026;
    let window = context.window;
    let id = context.id.clone();
    let lifecycle = &mut diagnostics.lifecycle;
    let ParsedCall {
        params,
        invocation,
        approval_id,
        ..
    } = call;
    let ack_session_message_ids = invocation.metadata.ack_session_message_ids;
    if require_mcp_scope(auth, crate::auth::SCOPE_MCP_LOCAL).is_some() {
        return tool_scope_denied(
            context,
            lifecycle.as_deref(),
            Some(crate::auth::SCOPE_MCP_LOCAL),
            format!("missing required scope: {}", crate::auth::SCOPE_MCP_LOCAL),
        );
    }
    if let Some(lc) = lifecycle.as_deref() {
        lc.capture_payload("effective_arguments", &params.arguments);
    }
    let resolved_project = match context.default_project {
        Some(project) => match runtime.resolve_project_input_for_auth(project, auth).await {
            Ok(resolved) => Some(resolved),
            Err(error) => {
                let mut result = error.into_tool_result();
                enforce_mcp_tool_result_egress(
                    runtime,
                    None,
                    crate::mcp_gateway::MCP_TOOL_NAME,
                    "mcp",
                    &mut result,
                );
                let result = mcp_runtime_tool_result_fallback(
                    result,
                    context.text_json_compat,
                    McpToolResultPresentation::Standard,
                );
                if let Some(lc) = lifecycle.as_deref() {
                    lc.dispatch_finished(true, Some(false), "tool_error");
                }
                return McpOutcome::Ok(rpc_result(
                    id,
                    if stateless_2026 {
                        mcp_stateless_result(result, false)
                    } else {
                        result
                    },
                ));
            }
        },
        None => None,
    };
    let canonical_project = resolved_project
        .as_ref()
        .map(|resolved| resolved.resolved_id.clone());
    let runner_client_id = resolved_project
        .as_ref()
        .map(|resolved| resolved.config.client_id.clone());
    let authority_event_out = diagnostics
        .correlation_out
        .as_deref_mut()
        .map(|correlation| &mut correlation.authority_event);
    let mut result = crate::mcp_gateway::call(
        runtime,
        params.arguments,
        auth,
        approval_id.as_deref(),
        canonical_project.as_deref(),
        runner_client_id.as_deref(),
        authority_event_out,
    )
    .await;
    if context.surface != crate::mcp::request_policy::McpSurface::Cli {
        runtime.add_peer_collaboration_to_mcp_call_result(
            &mut result,
            auth,
            window,
            canonical_project.as_deref(),
            &ack_session_message_ids,
        );
    }
    enforce_mcp_value_egress(
        runtime,
        canonical_project.as_deref(),
        crate::mcp_gateway::MCP_TOOL_NAME,
        "mcp",
        &mut result,
    );
    let ok = result.get("isError").and_then(Value::as_bool) != Some(true);
    if let Some(lc) = lifecycle.as_deref() {
        lc.dispatch_finished(true, Some(ok), if ok { "success" } else { "tool_error" });
    }
    return McpOutcome::Ok(rpc_result(
        id,
        if stateless_2026 {
            mcp_stateless_result(result, false)
        } else {
            result
        },
    ));
}

pub(super) async fn plugin(
    context: &CallContext<'_>,
    diagnostics: &mut CallDiagnostics<'_>,
    call: ParsedCall,
) -> McpOutcome {
    let runtime = context.runtime;
    let auth = context.auth;
    let stateless_2026 = context.stateless_2026;
    let window = context.window;
    let id = context.id.clone();
    let lifecycle = &mut diagnostics.lifecycle;
    let correlation_out = &mut diagnostics.correlation_out;
    let ParsedCall {
        params,
        result_presentation,
        invocation,
        approval_id,
        ..
    } = call;
    let ack_session_message_ids = invocation.metadata.ack_session_message_ids;
    let recording_session_selector = invocation.recording_session_selector;
    let recording_session_id = recording_session_selector.clone();
    let call = match ToolCall::from_tool_name(&params.name, params.arguments.clone()) {
        Ok(call) => call,
        Err(message) => {
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_failed("invalid_arguments");
                lc.dispatch_finished(false, Some(false), "invalid_arguments");
            }
            return McpOutcome::BadRequest(rpc_error(id, -32602, message));
        }
    };
    let ToolCall::PluginTool(plugin) = call else {
        unreachable!("plugin_tool parser must yield ToolCall::PluginTool");
    };
    let recording_session_id =
        match canonicalize_recording_session_id(runtime, recording_session_id, auth) {
            Ok(session_id) => session_id,
            Err(message) => {
                if let Some(lc) = lifecycle.as_deref() {
                    lc.dispatch_failed("invalid_arguments");
                    lc.dispatch_finished(false, Some(false), "invalid_arguments");
                }
                return McpOutcome::BadRequest(rpc_error(id, -32602, message));
            }
        };
    if let Some(lc) = lifecycle.as_deref() {
        lc.capture_payload_lazy("effective_arguments", || {
            crate::plugin_gateway::audit_arguments(&params.arguments)
        });
    }
    let invocation = match crate::plugin_gateway::invoke(
        runtime,
        plugin,
        recording_session_id.as_deref(),
        auth,
        crate::tool_runtime::sessions::SessionTransport::Mcp,
        approval_id.as_deref(),
    )
    .await
    {
        Ok(invocation) => invocation,
        Err(SpecializedGovernanceDenial::Scope {
            required_scope,
            description,
        }) => {
            return tool_scope_denied(
                context,
                lifecycle.as_deref(),
                Some(required_scope),
                description,
            );
        }
        Err(SpecializedGovernanceDenial::Tool {
            mut result,
            canonical_project,
        }) => {
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_failed("specialized_governance_denied");
                lc.dispatch_finished(true, Some(false), "tool_error");
            }
            enforce_mcp_tool_result_egress(
                runtime,
                canonical_project.as_deref(),
                crate::plugin_gateway::PLUGIN_TOOL_NAME,
                "mcp",
                &mut result,
            );
            let project = recording_session_id
                .as_deref()
                .and_then(|session_id| runtime.sessions.session_project(session_id).flatten());
            if context.surface != crate::mcp::request_policy::McpSurface::Cli {
                runtime.add_peer_collaboration_projection(
                    &mut result,
                    auth,
                    window,
                    project.as_deref(),
                    &ack_session_message_ids,
                );
            }

            let result = mcp_runtime_tool_result_fallback(
                result,
                context.text_json_compat,
                result_presentation,
            );
            return McpOutcome::Ok(rpc_result(
                id,
                if stateless_2026 {
                    mcp_stateless_result(result, false)
                } else {
                    result
                },
            ));
        }
    };
    let ok = invocation.success();
    if let Some(slot) = correlation_out.as_deref_mut() {
        let mut correlation = crate::tool_runtime::ToolCallCorrelation::default();
        if let Some(session_id) = recording_session_id.as_deref() {
            let project = runtime.sessions.session_project(session_id).flatten();
            correlation.resolved_project = project.clone();
            correlation.add_workflow_session(crate::tool_runtime::WorkflowSessionCorrelation {
                session_id: session_id.to_string(),
                project,
                relation: crate::tool_runtime::WorkflowSessionCorrelationRelation::Recording,
            });
        }
        if let Some(event) = invocation.authority_event() {
            correlation.authority_event = Some(event.clone());
        }
        *slot = correlation;
    }
    if let Some(lc) = lifecycle.as_deref() {
        lc.capture_payload_lazy("specialized_governance", || {
            invocation.policy().audit_projection()
        });
        lc.dispatch_finished(true, Some(ok), if ok { "success" } else { "tool_error" });
    }
    let project = invocation
        .canonical_project()
        .map(str::to_string)
        .or_else(|| {
            recording_session_id
                .as_deref()
                .and_then(|session_id| runtime.sessions.session_project(session_id).flatten())
        });
    let mut result = invocation.to_mcp_result();
    enforce_mcp_value_egress(
        runtime,
        invocation.canonical_project(),
        crate::plugin_gateway::PLUGIN_TOOL_NAME,
        "mcp",
        &mut result,
    );
    if context.surface != crate::mcp::request_policy::McpSurface::Cli {
        runtime.add_peer_collaboration_to_mcp_call_result(
            &mut result,
            auth,
            window,
            project.as_deref(),
            &ack_session_message_ids,
        );
    }
    return McpOutcome::Ok(rpc_result(
        id,
        if stateless_2026 {
            mcp_stateless_result(result, false)
        } else {
            result
        },
    ));
}

pub(super) async fn ssh_resource(
    context: &CallContext<'_>,
    diagnostics: &mut CallDiagnostics<'_>,
    call: ParsedCall,
) -> McpOutcome {
    let runtime = context.runtime;
    let auth = context.auth;
    let stateless_2026 = context.stateless_2026;
    let window = context.window;
    let id = context.id.clone();
    let lifecycle = &mut diagnostics.lifecycle;
    let correlation_out = &mut diagnostics.correlation_out;
    let ParsedCall {
        params,
        result_presentation,
        invocation,
        approval_id,
        ..
    } = call;
    let ack_session_message_ids = invocation.metadata.ack_session_message_ids;
    let recording_session_selector = invocation.recording_session_selector;
    let recording_session_id = recording_session_selector.clone();
    // Resolve once so a valid short recorder can drive the same best-effort
    // fallback Project projection as its canonical id. Defer ref errors until
    // business parsing succeeds to preserve the existing fallback precedence.
    let canonical_recording_session_id =
        canonicalize_recording_session_id(runtime, recording_session_id.clone(), auth);
    let recorder_project = || {
        canonical_recording_session_id
            .as_ref()
            .ok()
            .and_then(|session_id| session_id.as_deref())
            .and_then(|session_id| runtime.sessions.session_project(session_id).flatten())
    };
    let policy = match crate::ssh_resource_gateway::operation_policy(&params.arguments) {
        Ok(policy) => policy,
        Err(_) => {
            if let Some(lc) = lifecycle.as_deref() {
                lc.capture_payload_lazy("effective_arguments", || {
                    crate::ssh_resource_gateway::audit_arguments(&params.arguments)
                });
            }
            let mut result =
                crate::ssh_resource_gateway::call(runtime, params.arguments, auth).await;
            let project = recorder_project();
            enforce_mcp_value_egress(
                runtime,
                project.as_deref(),
                crate::ssh_resource_gateway::SSH_RESOURCE_TOOL_NAME,
                "mcp",
                &mut result,
            );
            if context.surface != crate::mcp::request_policy::McpSurface::Cli {
                runtime.add_peer_collaboration_to_mcp_call_result(
                    &mut result,
                    auth,
                    window,
                    project.as_deref(),
                    &ack_session_message_ids,
                );
            }
            let ok = result.get("isError").and_then(Value::as_bool) != Some(true);
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_finished(true, Some(ok), if ok { "success" } else { "tool_error" });
            }
            return McpOutcome::Ok(rpc_result(
                id,
                if stateless_2026 {
                    mcp_stateless_result(result, false)
                } else {
                    result
                },
            ));
        }
    };
    let request = match serde_json::from_value::<crate::tool_runtime::SshResourceToolCall>(
        params.arguments.clone(),
    ) {
        Ok(request) if request.validate().is_ok() => request,
        _ => {
            if let Some(lc) = lifecycle.as_deref() {
                lc.capture_payload_lazy("effective_arguments", || {
                    crate::ssh_resource_gateway::audit_arguments(&params.arguments)
                });
            }
            let mut result =
                crate::ssh_resource_gateway::call(runtime, params.arguments, auth).await;
            let project = recorder_project();
            enforce_mcp_value_egress(
                runtime,
                project.as_deref(),
                crate::ssh_resource_gateway::SSH_RESOURCE_TOOL_NAME,
                "mcp",
                &mut result,
            );
            if context.surface != crate::mcp::request_policy::McpSurface::Cli {
                runtime.add_peer_collaboration_to_mcp_call_result(
                    &mut result,
                    auth,
                    window,
                    project.as_deref(),
                    &ack_session_message_ids,
                );
            }
            let ok = result.get("isError").and_then(Value::as_bool) != Some(true);
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_finished(true, Some(ok), if ok { "success" } else { "tool_error" });
            }
            return McpOutcome::Ok(rpc_result(
                id,
                if stateless_2026 {
                    mcp_stateless_result(result, false)
                } else {
                    result
                },
            ));
        }
    };
    let recording_session_id = match canonical_recording_session_id {
        Ok(session_id) => session_id,
        Err(message) => {
            if let Some(lc) = lifecycle.as_deref() {
                lc.dispatch_failed("invalid_arguments");
                lc.dispatch_finished(false, Some(false), "invalid_arguments");
            }
            return McpOutcome::BadRequest(rpc_error(id, -32602, message));
        }
    };
    let invocation = match crate::ssh_resource_gateway::invoke(
        runtime,
        request,
        recording_session_id.as_deref(),
        auth,
        crate::tool_runtime::sessions::SessionTransport::Mcp,
        approval_id.as_deref(),
    )
    .await
    {
        Ok(invocation) => invocation,
        Err(SpecializedGovernanceDenial::Scope {
            required_scope,
            description,
        }) => {
            if let Some(lc) = lifecycle.as_deref() {
                lc.capture_payload_lazy("specialized_governance", || policy.audit_projection());
            }
            return tool_scope_denied(
                context,
                lifecycle.as_deref(),
                Some(required_scope),
                description,
            );
        }
        Err(SpecializedGovernanceDenial::Tool {
            mut result,
            canonical_project,
        }) => {
            if let Some(lc) = lifecycle.as_deref() {
                lc.capture_payload_lazy("specialized_governance", || policy.audit_projection());
                lc.dispatch_failed("specialized_governance_denied");
                lc.dispatch_finished(true, Some(false), "tool_error");
            }
            enforce_mcp_tool_result_egress(
                runtime,
                canonical_project.as_deref(),
                crate::ssh_resource_gateway::SSH_RESOURCE_TOOL_NAME,
                "mcp",
                &mut result,
            );
            let project = recording_session_id
                .as_deref()
                .and_then(|session_id| runtime.sessions.session_project(session_id).flatten());
            if context.surface != crate::mcp::request_policy::McpSurface::Cli {
                runtime.add_peer_collaboration_projection(
                    &mut result,
                    auth,
                    window,
                    project.as_deref(),
                    &ack_session_message_ids,
                );
            }

            let result = mcp_runtime_tool_result_fallback(
                result,
                context.text_json_compat,
                result_presentation,
            );
            return McpOutcome::Ok(rpc_result(
                id,
                if stateless_2026 {
                    mcp_stateless_result(result, false)
                } else {
                    result
                },
            ));
        }
    };
    let ok = invocation.success();
    if let Some(slot) = correlation_out.as_deref_mut() {
        let mut correlation = crate::tool_runtime::ToolCallCorrelation::default();
        if let Some(session_id) = recording_session_id.as_deref() {
            let project = runtime.sessions.session_project(session_id).flatten();
            correlation.resolved_project = project.clone();
            correlation.add_workflow_session(crate::tool_runtime::WorkflowSessionCorrelation {
                session_id: session_id.to_string(),
                project,
                relation: crate::tool_runtime::WorkflowSessionCorrelationRelation::Recording,
            });
        }
        if let Some(event) = invocation.authority_event() {
            correlation.authority_event = Some(event.clone());
        }
        *slot = correlation;
    }
    if let Some(lc) = lifecycle.as_deref() {
        lc.capture_payload_lazy("effective_arguments", || {
            crate::ssh_resource_gateway::audit_arguments(&params.arguments)
        });
        lc.capture_payload_lazy("specialized_governance", || {
            invocation.policy().audit_projection()
        });
        lc.dispatch_finished(true, Some(ok), if ok { "success" } else { "tool_error" });
    }
    let project = invocation
        .canonical_project()
        .map(str::to_string)
        .or_else(|| {
            recording_session_id
                .as_deref()
                .and_then(|session_id| runtime.sessions.session_project(session_id).flatten())
        });
    let mut result = invocation.to_mcp_result();
    enforce_mcp_value_egress(
        runtime,
        invocation.canonical_project(),
        crate::ssh_resource_gateway::SSH_RESOURCE_TOOL_NAME,
        "mcp",
        &mut result,
    );
    if context.surface != crate::mcp::request_policy::McpSurface::Cli {
        runtime.add_peer_collaboration_to_mcp_call_result(
            &mut result,
            auth,
            window,
            project.as_deref(),
            &ack_session_message_ids,
        );
    }
    return McpOutcome::Ok(rpc_result(
        id,
        if stateless_2026 {
            mcp_stateless_result(result, false)
        } else {
            result
        },
    ));
}

fn enforce_mcp_tool_result_egress(
    runtime: &crate::tool_runtime::ToolRuntime,
    canonical_project: Option<&str>,
    tool_name: &str,
    transport: &str,
    result: &mut crate::tool_runtime::ToolResult,
) {
    runtime.data_egress.enforce_tool_result(
        runtime.security_db.as_ref(),
        canonical_project,
        tool_name,
        transport,
        "local",
        result,
    );
}

fn enforce_mcp_value_egress(
    runtime: &crate::tool_runtime::ToolRuntime,
    canonical_project: Option<&str>,
    tool_name: &str,
    transport: &str,
    result: &mut Value,
) {
    let is_error = result.get("isError").and_then(Value::as_bool) == Some(true);
    let mut tool_result = if is_error {
        crate::tool_runtime::ToolResult::err_with_output(
            "MCP gateway result reported an error",
            result.clone(),
        )
    } else {
        crate::tool_runtime::ToolResult::ok(result.clone())
    };
    enforce_mcp_tool_result_egress(
        runtime,
        canonical_project,
        tool_name,
        transport,
        &mut tool_result,
    );
    let has_gateway_shape = tool_result.output.get("content").is_some()
        || tool_result.output.get("structuredContent").is_some();
    if has_gateway_shape {
        *result = tool_result.output;
    } else {
        *result = json!({
            "content": [{
                "type": "text",
                "text": tool_result
                    .error
                    .clone()
                    .unwrap_or_else(|| "MCP gateway result was blocked".to_string()),
            }],
            "structuredContent": tool_result.output,
            "isError": true,
        });
    }
}
