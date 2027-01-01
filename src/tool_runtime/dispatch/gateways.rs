//! Specialized plugin and named-SSH governance entry points.

use super::*;

impl ToolRuntime {
    pub(super) async fn dispatch_plugin_gateway(
        &self,
        plugin: crate::tool_runtime::PluginToolCall,
        recording_session_id: Option<&str>,
        auth: Option<&AuthContext>,
        transport: sessions::SessionTransport,
        approval_id: Option<&str>,
        correlation: &mut crate::tool_runtime::window_activity::ToolCallCorrelation,
    ) -> ToolResult {
        match crate::plugin_gateway::invoke(
            self,
            plugin,
            recording_session_id,
            auth,
            transport,
            approval_id,
        )
        .await
        {
            Ok(invocation) => {
                let mut result = invocation.to_tool_result();
                if let Some(event) = invocation.authority_event() {
                    correlation.authority_event = Some(event.clone());
                }
                self.data_egress.enforce_tool_result(
                    self.security_db.as_ref(),
                    invocation.canonical_project(),
                    crate::plugin_gateway::PLUGIN_TOOL_NAME,
                    transport.as_str(),
                    "local",
                    &mut result,
                );
                result
            }
            Err(crate::tool_runtime::specialized::SpecializedGovernanceDenial::Scope {
                required_scope,
                description,
            }) => ToolResult::err_with_output(
                description,
                serde_json::json!({
                    "failure_kind": "insufficient_scope",
                    "required_scope": required_scope,
                    "dispatch_certainty": "not_started",
                }),
            ),
            Err(crate::tool_runtime::specialized::SpecializedGovernanceDenial::Tool {
                mut result,
                canonical_project,
            }) => {
                self.data_egress.enforce_tool_result(
                    self.security_db.as_ref(),
                    canonical_project.as_deref(),
                    crate::plugin_gateway::PLUGIN_TOOL_NAME,
                    transport.as_str(),
                    "local",
                    &mut result,
                );
                result
            }
        }
    }

    pub(super) async fn dispatch_ssh_resource_gateway(
        &self,
        ssh_resource: crate::tool_runtime::SshResourceToolCall,
        recording_session_id: Option<&str>,
        auth: Option<&AuthContext>,
        transport: sessions::SessionTransport,
        approval_id: Option<&str>,
        correlation: &mut crate::tool_runtime::window_activity::ToolCallCorrelation,
    ) -> ToolResult {
        match crate::ssh_resource_gateway::invoke(
            self,
            ssh_resource,
            recording_session_id,
            auth,
            transport,
            approval_id,
        )
        .await
        {
            Ok(invocation) => {
                let mut result = invocation.to_tool_result();
                if let Some(event) = invocation.authority_event() {
                    correlation.authority_event = Some(event.clone());
                }
                self.data_egress.enforce_tool_result(
                    self.security_db.as_ref(),
                    invocation.canonical_project(),
                    crate::ssh_resource_gateway::SSH_RESOURCE_TOOL_NAME,
                    transport.as_str(),
                    "local",
                    &mut result,
                );
                result
            }
            Err(crate::tool_runtime::specialized::SpecializedGovernanceDenial::Scope {
                required_scope,
                description,
            }) => ToolResult::err_with_output(
                description,
                serde_json::json!({
                    "failure_kind": "insufficient_scope",
                    "required_scope": required_scope,
                    "dispatch_certainty": "not_started",
                }),
            ),
            Err(crate::tool_runtime::specialized::SpecializedGovernanceDenial::Tool {
                mut result,
                canonical_project,
            }) => {
                self.data_egress.enforce_tool_result(
                    self.security_db.as_ref(),
                    canonical_project.as_deref(),
                    crate::ssh_resource_gateway::SSH_RESOURCE_TOOL_NAME,
                    transport.as_str(),
                    "local",
                    &mut result,
                );
                result
            }
        }
    }
}
