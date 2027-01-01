//! Action-sensitive governance and the canonical Computer entry points.

use super::*;
pub(super) fn computer_observe_policy(
    call: &ComputerObserveToolCall,
) -> SpecializedOperationPolicy {
    use ComputerObserveToolCall::*;
    match call {
        Displays { .. } | SnapshotDisplay { .. } => SpecializedOperationPolicy::read_all(
            SpecializedSource::Computer,
            call.action_name(),
            &[SCOPE_COMPUTER_READ, SCOPE_COMPUTER_DISPLAY_READ],
        ),
        ReadClipboard { .. } => SpecializedOperationPolicy::read_all(
            SpecializedSource::Computer,
            call.action_name(),
            &[SCOPE_COMPUTER_READ, SCOPE_COMPUTER_CLIPBOARD_READ],
        ),
        Targets
        | Windows { .. }
        | Applications { .. }
        | AccessibilityStatus { .. }
        | AccessibilityTree { .. }
        | FindElements { .. }
        | ElementState { .. }
        | SnapshotWindow { .. } => SpecializedOperationPolicy::read(
            SpecializedSource::Computer,
            call.action_name(),
            SCOPE_COMPUTER_READ,
        ),
    }
}

pub(super) fn computer_control_policy(
    call: &ComputerControlToolCall,
) -> SpecializedOperationPolicy {
    use ComputerControlToolCall::*;
    match call {
        Press {
            observe_after: Some(_),
            ..
        }
        | InputText {
            observe_after: Some(_),
            ..
        }
        | Scroll {
            observe_after: Some(_),
            ..
        } => SpecializedOperationPolicy::consequential_all(
            SpecializedSource::Computer,
            call.action_name(),
            &[SCOPE_COMPUTER_CONTROL, SCOPE_COMPUTER_READ],
            "computer_control",
        ),
        LaunchApplication { .. } => SpecializedOperationPolicy::consequential(
            SpecializedSource::Computer,
            call.action_name(),
            SCOPE_COMPUTER_LAUNCH,
            "computer_control",
        ),
        PointerMove { .. } | PointerClick { .. } => SpecializedOperationPolicy::consequential_all(
            SpecializedSource::Computer,
            call.action_name(),
            &[
                SCOPE_COMPUTER_READ,
                SCOPE_COMPUTER_DISPLAY_READ,
                SCOPE_COMPUTER_CONTROL,
                SCOPE_COMPUTER_POINTER_CONTROL,
            ],
            "computer_control",
        ),
        WriteClipboard { .. } => SpecializedOperationPolicy::consequential_all(
            SpecializedSource::Computer,
            call.action_name(),
            &[SCOPE_COMPUTER_CONTROL, SCOPE_COMPUTER_CLIPBOARD_WRITE],
            "computer_control",
        ),
        ActivateWindow { .. }
        | Press { .. }
        | Select { .. }
        | Focus { .. }
        | ScrollToElement { .. }
        | Scroll { .. }
        | Key { .. }
        | InputText { .. } => SpecializedOperationPolicy::consequential(
            SpecializedSource::Computer,
            call.action_name(),
            SCOPE_COMPUTER_CONTROL,
            "computer_control",
        ),
    }
}

impl ToolRuntime {
    pub(crate) async fn invoke_computer_observe_gateway(
        &self,
        call: ComputerObserveToolCall,
        recording_session_id: Option<&str>,
        auth: Option<&AuthContext>,
        transport: SessionTransport,
        approval_id: Option<&str>,
    ) -> Result<
        (
            ToolResult,
            crate::tool_runtime::specialized::SpecializedGatewayMeta,
        ),
        SpecializedGovernanceDenial,
    > {
        let policy = computer_observe_policy(&call);
        let identity = json!({"action": call.action_name()});
        let business_args = serde_json::to_value(&call).unwrap_or(Value::Null);
        let permit = self
            .govern_specialized_invocation_on_project_with_approval(
                "observe_computer",
                policy,
                transport,
                recording_session_id,
                auth,
                &identity,
                None,
                approval_id,
                &business_args,
            )
            .await?;
        let canonical_project = permit.canonical_project().map(str::to_string);
        let result = self
            .dispatch_computer_tool(ToolCall::ComputerObserve(call), auth)
            .await;
        let (dispatch_certainty, failure_kind) =
            crate::tool_runtime::specialized::specialized_terminal(&result);
        let authority_event = self.finish_specialized_invocation(
            permit,
            result.success,
            dispatch_certainty,
            failure_kind,
        );
        Ok((
            result,
            crate::tool_runtime::specialized::SpecializedGatewayMeta {
                result: ToolResult::ok(Value::Null),
                canonical_project,
                authority_event,
            },
        ))
    }

    pub(crate) async fn invoke_computer_control_gateway(
        &self,
        call: ComputerControlToolCall,
        recording_session_id: Option<&str>,
        auth: Option<&AuthContext>,
        transport: SessionTransport,
        approval_id: Option<&str>,
    ) -> Result<
        (
            ToolResult,
            crate::tool_runtime::specialized::SpecializedGatewayMeta,
        ),
        SpecializedGovernanceDenial,
    > {
        let policy = computer_control_policy(&call);
        let identity = json!({"action": call.action_name()});
        let business_args = serde_json::to_value(&call).unwrap_or(Value::Null);
        let permit = self
            .govern_specialized_invocation_on_project_with_approval(
                "control_computer",
                policy,
                transport,
                recording_session_id,
                auth,
                &identity,
                None,
                approval_id,
                &business_args,
            )
            .await?;
        let canonical_project = permit.canonical_project().map(str::to_string);
        let result = self
            .dispatch_computer_tool(ToolCall::ComputerControl(call), auth)
            .await;
        let (dispatch_certainty, failure_kind) =
            crate::tool_runtime::specialized::specialized_terminal(&result);
        let authority_event = self.finish_specialized_invocation(
            permit,
            result.success,
            dispatch_certainty,
            failure_kind,
        );
        Ok((
            result,
            crate::tool_runtime::specialized::SpecializedGatewayMeta {
                result: ToolResult::ok(Value::Null),
                canonical_project,
                authority_event,
            },
        ))
    }

    pub(in crate::tool_runtime) async fn dispatch_computer_tool(
        &self,
        call: ToolCall,
        auth: Option<&AuthContext>,
    ) -> ToolResult {
        match call {
            ToolCall::ComputerObserve(call) => self.dispatch_computer_observation(call, auth).await,
            ToolCall::ComputerControl(call) => self.dispatch_computer_control(call, auth).await,
            ToolCall::ComputerSaveSnapshot {
                project,
                path,
                client_id,
                surface_id,
                region,
                max_width,
                max_height,
                ..
            } => {
                self.save_computer_snapshot_artifact(
                    project, path, client_id, surface_id, region, max_width, max_height, auth,
                )
                .await
            }
            _ => ToolResult::err("invalid computer tool dispatch".to_string()),
        }
    }
}
