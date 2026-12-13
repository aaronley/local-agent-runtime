//! Bounded, transport-neutral protocol for the Runner-owned stdio MCP gateway.
//!
//! This is intentionally not a raw JSON-RPC tunnel. Provider inventory rides
//! normal Runner registration; request traffic contains only passive provider
//! lifecycle status, `tools/list`, and `tools/call`.

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;

pub const MCP_GATEWAY_MAX_PROVIDERS: usize = 8;
pub const MCP_GATEWAY_MAX_ENV_MAPPINGS: usize = 64;
pub const MCP_GATEWAY_MAX_HEADER_MAPPINGS: usize = 16;
pub const MCP_GATEWAY_MAX_URL_BYTES: usize = 2 * 1024;
pub const MCP_GATEWAY_MAX_PROVIDER_ID_BYTES: usize = 64;
pub const MCP_GATEWAY_MAX_PROVIDER_NAME_BYTES: usize = 128;
pub const MCP_GATEWAY_MAX_TOOL_COUNT: usize = 128;
pub const MCP_GATEWAY_MAX_TOOL_NAME_BYTES: usize = 128;
/// Composite third-party tools keep operational documentation in `description`.
/// `DEFAULT` is a Runner operator setting; `MAX` is the protocol hard cap on
/// both Runner and Server. The complete tools/list message remains bounded.
pub const MCP_GATEWAY_DEFAULT_DESCRIPTION_BYTES: usize = 64 * 1024;
pub const MCP_GATEWAY_MAX_DESCRIPTION_BYTES: usize = 256 * 1024;
pub const MCP_GATEWAY_MAX_SCHEMA_BYTES: usize = 64 * 1024;
pub const MCP_GATEWAY_MAX_ARGUMENT_BYTES: usize = 64 * 1024;
pub const MCP_GATEWAY_MAX_STRUCTURED_CONTENT_BYTES: usize = 512 * 1024;
pub const MCP_GATEWAY_MAX_TEXT_CONTENT_BYTES: usize = 512 * 1024;
/// Existing non-image aggregate result budget. Image and embedded-resource payloads are accounted separately.
pub const MCP_GATEWAY_MAX_RESULT_BYTES: usize = 512 * 1024;
pub const MCP_GATEWAY_MAX_IMAGE_BYTES: usize = crate::artifact_policy::MAX_MCP_IMAGE_BYTES;
pub const MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES: usize = ((MCP_GATEWAY_MAX_IMAGE_BYTES + 2) / 3) * 4;
pub const MCP_GATEWAY_MAX_IMAGE_MIME_BYTES: usize = 64;
/// Embedded binary resources have an independent decoded and Base64 budget.
pub const MCP_GATEWAY_MAX_RESOURCE_BYTES: usize = 512 * 1024;
pub const MCP_GATEWAY_MAX_RESOURCE_BASE64_BYTES: usize =
    ((MCP_GATEWAY_MAX_RESOURCE_BYTES + 2) / 3) * 4;
pub const MCP_GATEWAY_MAX_RESOURCE_URI_BYTES: usize = 2 * 1024;
pub const MCP_GATEWAY_MAX_RESOURCE_MIME_BYTES: usize = 128;
pub const MCP_GATEWAY_MAX_PROVIDER_STDERR_BYTES: usize = 8 * 1024;
pub const MCP_GATEWAY_MAX_PROVIDER_STDERR_LINES: usize = 32;
pub const MCP_GATEWAY_MAX_PROVIDER_DIAGNOSTICS_BYTES: usize = 12 * 1024;
/// Maximum serialized typed tool result: non-image metadata plus separately bounded image/resource payloads.
pub const MCP_GATEWAY_MAX_RESULT_WIRE_BYTES: usize = MCP_GATEWAY_MAX_RESULT_BYTES
    + MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES
    + MCP_GATEWAY_MAX_RESOURCE_BASE64_BYTES;
/// Small fixed allowance for the typed Runner<->Server response envelope around a tool result.
pub const MCP_GATEWAY_MAX_TOOL_RESULT_MESSAGE_BYTES: usize =
    MCP_GATEWAY_MAX_RESULT_WIRE_BYTES + 4 * 1024;
/// Provider stdout must be bounded before JSON parsing; only a valid tools/call image result may survive the larger inbound allowance.
pub const MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES: usize =
    MCP_GATEWAY_MAX_TOOL_RESULT_MESSAGE_BYTES + 4 * 1024;
pub const MCP_GATEWAY_MAX_CONTENT_ITEMS: usize = 32;
pub const MCP_GATEWAY_MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MCP_GATEWAY_MAX_JSON_DEPTH: usize = 16;
pub const MCP_GATEWAY_MAX_JSON_NODES: usize = 4_096;
pub const MCP_GATEWAY_MAX_JSON_STRING_BYTES: usize = 512 * 1024;

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpGatewayRequest {
    ProviderStatus {
        provider_id: String,
        provider_instance_id: String,
        /// An older Server does not request the additive diagnostics response field.
        #[serde(default, skip_serializing_if = "is_false")]
        include_diagnostics: bool,
        /// An older Server cannot validate remote HTTP diagnostics (where
        /// `process_alive` is false while `transport_connected` is true, or
        /// `transport` is present). Keep this independently negotiated.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_remote_diagnostics: bool,
    },
    ToolsList {
        provider_id: String,
        provider_instance_id: String,
    },
    ToolsCall {
        provider_id: String,
        provider_instance_id: String,
        name: String,
        arguments: Value,
        expected_schema: McpGatewaySchemaObservation,
        /// An older Server never opts in to resource_link on this closed result wire.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_resource_links: bool,
        /// Embedded resources are an independent additive result variant.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_embedded_resources: bool,
    },
}

impl McpGatewayRequest {
    pub fn provider_id(&self) -> &str {
        match self {
            Self::ProviderStatus { provider_id, .. }
            | Self::ToolsList { provider_id, .. }
            | Self::ToolsCall { provider_id, .. } => provider_id,
        }
    }

    pub fn provider_instance_id(&self) -> &str {
        match self {
            Self::ProviderStatus {
                provider_instance_id,
                ..
            }
            | Self::ToolsList {
                provider_instance_id,
                ..
            }
            | Self::ToolsCall {
                provider_instance_id,
                ..
            } => provider_instance_id,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpGatewayDispatchState {
    NotStarted,
    OutcomeUnknown,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpGatewayProviderState {
    NeverStarted,
    Healthy,
    ConnectionRetired,
    Busy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpGatewayTransportKind {
    #[default]
    Stdio,
    StreamableHttp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpGatewayProviderPhase {
    Configured,
    Spawning,
    Spawned,
    Initializing,
    Initialized,
    Listing,
    Ready,
    Calling,
    Failed,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGatewayProviderDiagnostics {
    pub phase: McpGatewayProviderPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<McpGatewayTransportKind>,
    pub process_alive: bool,
    pub transport_connected: bool,
    pub protocol_initialized: bool,
    pub tools_discovered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_protocol_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_successful_call_unix_ms: Option<u64>,
    /// Logical connection attempt within this provider instance; absent on legacy Runners.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_generation: Option<u64>,
    /// Generation of the last valid, non-error tool result (may be historical).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_successful_call_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Legacy inbound-only field; accept its old bounded wire shape, but
    /// never retain or serialize its untrusted text.
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "discard_legacy_stderr_tail"
    )]
    pub stderr_tail: Option<String>,
}

fn discard_legacy_stderr_tail<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let legacy = Option::<String>::deserialize(deserializer)?;
    if let Some(text) = legacy.as_deref() {
        if text.len() > MCP_GATEWAY_MAX_PROVIDER_STDERR_BYTES
            || text.lines().count() > MCP_GATEWAY_MAX_PROVIDER_STDERR_LINES
            || validate_text_controls(text, "legacy provider stderr").is_err()
        {
            return Err(serde::de::Error::custom("invalid legacy provider stderr"));
        }
    }
    Ok(None)
}

impl Default for McpGatewayProviderDiagnostics {
    fn default() -> Self {
        Self {
            phase: McpGatewayProviderPhase::Configured,
            transport: None,
            process_alive: false,
            transport_connected: false,
            protocol_initialized: false,
            tools_discovered: false,
            negotiated_protocol_version: None,
            last_successful_call_unix_ms: None,
            connection_generation: None,
            last_successful_call_generation: None,
            failure_stage: None,
            error_code: None,
            stderr_tail: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGatewayProvider {
    pub provider_id: String,
    pub provider_instance_id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGatewayTool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(
        default,
        rename = "outputSchema",
        skip_serializing_if = "Option::is_none"
    )]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
    #[serde(default, rename = "_meta", skip_serializing_if = "Option::is_none")]
    pub meta: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGatewaySchemaObservation {
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    #[serde(
        default,
        rename = "outputSchema",
        skip_serializing_if = "Option::is_none"
    )]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

impl McpGatewayTool {
    pub fn schema_observation(&self) -> McpGatewaySchemaObservation {
        McpGatewaySchemaObservation {
            input_schema: self.input_schema.clone(),
            output_schema: self.output_schema.clone(),
            annotations: self.annotations.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpGatewayTextResourceContents {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub text: String,
    #[serde(default, rename = "_meta", skip_serializing_if = "Option::is_none")]
    pub meta: Option<serde_json::Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpGatewayBlobResourceContents {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    pub blob: String,
    #[serde(default, rename = "_meta", skip_serializing_if = "Option::is_none")]
    pub meta: Option<serde_json::Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum McpGatewayResourceContents {
    Text(McpGatewayTextResourceContents),
    Blob(McpGatewayBlobResourceContents),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum McpGatewayContent {
    Text {
        text: String,
    },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
    #[serde(rename = "resource")]
    EmbeddedResource {
        resource: McpGatewayResourceContents,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        annotations: Option<serde_json::Map<String, Value>>,
        #[serde(default, rename = "_meta", skip_serializing_if = "Option::is_none")]
        meta: Option<serde_json::Map<String, Value>>,
    },
    #[serde(rename = "resource_link")]
    ResourceLink {
        uri: String,
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, rename = "mimeType", skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        annotations: Option<serde_json::Map<String, Value>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        icons: Option<Vec<serde_json::Map<String, Value>>>,
        #[serde(default, rename = "_meta", skip_serializing_if = "Option::is_none")]
        meta: Option<serde_json::Map<String, Value>>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGatewayToolResult {
    pub content: Vec<McpGatewayContent>,
    #[serde(
        default,
        rename = "structuredContent",
        skip_serializing_if = "Option::is_none"
    )]
    pub structured_content: Option<Value>,
    #[serde(default, rename = "isError")]
    pub is_error: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpGatewayResponsePayload {
    ProviderStatus {
        state: McpGatewayProviderState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        diagnostics: Option<McpGatewayProviderDiagnostics>,
    },
    Tools {
        tools: Vec<McpGatewayTool>,
    },
    ToolResult {
        result: McpGatewayToolResult,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGatewayError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGatewayResponse {
    pub dispatch_state: McpGatewayDispatchState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<McpGatewayResponsePayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<McpGatewayError>,
}

impl McpGatewayResponse {
    pub fn success(payload: McpGatewayResponsePayload) -> Self {
        Self {
            dispatch_state: McpGatewayDispatchState::Completed,
            payload: Some(payload),
            error: None,
        }
    }

    pub fn error(
        dispatch_state: McpGatewayDispatchState,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            dispatch_state,
            payload: None,
            error: Some(McpGatewayError {
                code: code.into(),
                message: message.into(),
            }),
        }
    }
}

pub fn validate_provider_id(value: &str) -> Result<(), String> {
    validate_identifier(
        value,
        "provider_id",
        MCP_GATEWAY_MAX_PROVIDER_ID_BYTES,
        true,
    )
}

pub fn validate_provider_instance_id(value: &str) -> Result<(), String> {
    validate_identifier(
        value,
        "provider_instance_id",
        MCP_GATEWAY_MAX_PROVIDER_ID_BYTES,
        false,
    )
}

pub fn validate_tool_name(value: &str) -> Result<(), String> {
    validate_identifier(value, "tool name", MCP_GATEWAY_MAX_TOOL_NAME_BYTES, false)
}

fn validate_identifier(
    value: &str,
    field: &str,
    max_bytes: usize,
    lowercase_only: bool,
) -> Result<(), String> {
    if value.is_empty() || value.len() > max_bytes {
        return Err(format!("{field} must contain 1..={max_bytes} bytes"));
    }
    let valid = value.bytes().all(|byte| {
        (if lowercase_only {
            byte.is_ascii_lowercase()
        } else {
            byte.is_ascii_alphanumeric()
        }) || byte.is_ascii_digit()
            || matches!(byte, b'_' | b'-' | b'.')
    });
    if !valid {
        let letters = if lowercase_only {
            "lowercase ASCII letters"
        } else {
            "ASCII letters"
        };
        return Err(format!(
            "{field} may contain only {letters}, digits, '_', '-', and '.'"
        ));
    }
    Ok(())
}

pub fn validate_provider_name(value: &str) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > MCP_GATEWAY_MAX_PROVIDER_NAME_BYTES {
        return Err(format!(
            "provider name must contain 1..={} bytes",
            MCP_GATEWAY_MAX_PROVIDER_NAME_BYTES
        ));
    }
    if value.chars().any(char::is_control) {
        return Err("provider name contains unsupported control characters".to_string());
    }
    Ok(())
}

pub fn validate_request(request: &McpGatewayRequest) -> Result<(), String> {
    match request {
        McpGatewayRequest::ProviderStatus {
            provider_id,
            provider_instance_id,
            ..
        }
        | McpGatewayRequest::ToolsList {
            provider_id,
            provider_instance_id,
        } => {
            validate_provider_id(provider_id)?;
            validate_provider_instance_id(provider_instance_id)
        }
        McpGatewayRequest::ToolsCall {
            provider_id,
            provider_instance_id,
            name,
            arguments,
            expected_schema,
            ..
        } => {
            validate_provider_id(provider_id)?;
            validate_provider_instance_id(provider_instance_id)?;
            validate_tool_name(name)?;
            if !arguments.is_object() {
                return Err("tool arguments must be a JSON object".to_string());
            }
            validate_json_value(arguments, MCP_GATEWAY_MAX_ARGUMENT_BYTES, "tool arguments")?;
            validate_schema_observation(expected_schema)?;
            Ok(())
        }
    }
}

pub fn validate_response(response: &McpGatewayResponse) -> Result<(), String> {
    let encoded = serde_json::to_vec(response)
        .map_err(|_| "bridge response could not be serialized".to_string())?;
    let max_message_bytes = if matches!(
        response.payload.as_ref(),
        Some(McpGatewayResponsePayload::ToolResult { .. })
    ) {
        MCP_GATEWAY_MAX_TOOL_RESULT_MESSAGE_BYTES
    } else {
        MCP_GATEWAY_MAX_MESSAGE_BYTES
    };
    if encoded.len() > max_message_bytes {
        return Err(format!(
            "bridge response exceeds maximum {max_message_bytes} bytes"
        ));
    }
    match (&response.payload, &response.error) {
        (Some(_), Some(_)) | (None, None) => {
            return Err("bridge response must contain exactly one payload or error".to_string())
        }
        (Some(_), None) if response.dispatch_state != McpGatewayDispatchState::Completed => {
            return Err("bridge response payload requires completed dispatch state".to_string())
        }
        (None, Some(error)) => validate_error(error)?,
        _ => {}
    }
    match response.payload.as_ref() {
        Some(McpGatewayResponsePayload::ProviderStatus { state, diagnostics }) => {
            if let Some(diagnostics) = diagnostics.as_ref() {
                validate_provider_diagnostics(diagnostics)?;
                if diagnostics.connection_generation.is_some() {
                    use McpGatewayProviderPhase as Phase;
                    let coherent = match state {
                        McpGatewayProviderState::NeverStarted => {
                            diagnostics.phase == Phase::Configured
                        }
                        McpGatewayProviderState::Healthy => {
                            matches!(diagnostics.phase, Phase::Initialized | Phase::Ready)
                        }
                        McpGatewayProviderState::ConnectionRetired => {
                            matches!(diagnostics.phase, Phase::Failed | Phase::Retired)
                        }
                        // The owner can hold the lock between phase transitions.
                        McpGatewayProviderState::Busy => true,
                    };
                    if !coherent {
                        return Err("provider status contradicts diagnostic phase".to_string());
                    }
                }
            }
            Ok(())
        }
        Some(McpGatewayResponsePayload::Tools { tools }) => validate_tools(tools),
        Some(McpGatewayResponsePayload::ToolResult { result }) => validate_tool_result(result),
        None => Ok(()),
    }
}

/// Validate a response against the exact request and its negotiated result
/// contract. A structurally valid response is not necessarily correlated.
pub fn validate_response_for_request(
    request: &McpGatewayRequest,
    response: &McpGatewayResponse,
) -> Result<(), String> {
    validate_response(response)?;
    match (request, response.payload.as_ref()) {
        (_, None) => Ok(()),
        (
            McpGatewayRequest::ProviderStatus {
                include_diagnostics,
                allow_remote_diagnostics,
                ..
            },
            Some(McpGatewayResponsePayload::ProviderStatus { diagnostics, .. }),
        ) => {
            if diagnostics.is_some() && !include_diagnostics {
                return Err("provider diagnostics were not negotiated".to_string());
            }
            if diagnostics.as_ref().is_some_and(|d| d.transport.is_some())
                && !allow_remote_diagnostics
            {
                return Err("remote provider diagnostics were not negotiated".to_string());
            }
            Ok(())
        }
        (McpGatewayRequest::ToolsList { .. }, Some(McpGatewayResponsePayload::Tools { .. })) => {
            Ok(())
        }
        (
            McpGatewayRequest::ToolsCall {
                allow_resource_links,
                allow_embedded_resources,
                ..
            },
            Some(McpGatewayResponsePayload::ToolResult { result }),
        ) => {
            for content in &result.content {
                match content {
                    McpGatewayContent::ResourceLink { .. } if !allow_resource_links => {
                        return Err("resource link was not negotiated".to_string());
                    }
                    McpGatewayContent::EmbeddedResource { .. } if !allow_embedded_resources => {
                        return Err("embedded resource was not negotiated".to_string());
                    }
                    _ => {}
                }
            }
            Ok(())
        }
        _ => Err("bridge response variant does not match the request".to_string()),
    }
}

fn validate_error(error: &McpGatewayError) -> Result<(), String> {
    validate_identifier(&error.code, "bridge error code", 80, true)?;
    if error.message.is_empty() || error.message.len() > 512 {
        return Err("bridge error message must contain 1..=512 bytes".to_string());
    }
    validate_text_controls(&error.message, "bridge error message")
}

pub fn validate_providers(providers: &[McpGatewayProvider]) -> Result<(), String> {
    if providers.len() > MCP_GATEWAY_MAX_PROVIDERS {
        return Err(format!(
            "provider count exceeds maximum {}",
            MCP_GATEWAY_MAX_PROVIDERS
        ));
    }
    let mut provider_ids = HashSet::new();
    let mut instance_ids = HashSet::new();
    for provider in providers {
        validate_provider_id(&provider.provider_id)?;
        validate_provider_instance_id(&provider.provider_instance_id)?;
        validate_provider_name(&provider.name)?;
        if !provider_ids.insert(provider.provider_id.as_str()) {
            return Err("duplicate bridge provider id".to_string());
        }
        if !instance_ids.insert(provider.provider_instance_id.as_str()) {
            return Err("duplicate bridge provider instance identity".to_string());
        }
    }
    Ok(())
}

pub fn validate_tools(tools: &[McpGatewayTool]) -> Result<(), String> {
    validate_tools_with_description_limit(tools, MCP_GATEWAY_MAX_DESCRIPTION_BYTES)
}

/// Runner-owned local policy may narrow, but never raise, this protocol limit.
pub fn validate_tools_with_description_limit(
    tools: &[McpGatewayTool],
    max_description_bytes: usize,
) -> Result<(), String> {
    if !(1..=MCP_GATEWAY_MAX_DESCRIPTION_BYTES).contains(&max_description_bytes) {
        return Err("invalid MCP description bound".to_string());
    }
    if tools.len() > MCP_GATEWAY_MAX_TOOL_COUNT {
        return Err(format!(
            "tool count exceeds maximum {}",
            MCP_GATEWAY_MAX_TOOL_COUNT
        ));
    }
    let mut names = HashSet::new();
    for tool in tools {
        validate_tool_name(&tool.name)?;
        if !names.insert(tool.name.as_str()) {
            return Err(format!("duplicate tool name '{}'", tool.name));
        }
        if let Some(title) = tool.title.as_deref() {
            if title.is_empty() || title.len() > MCP_GATEWAY_MAX_PROVIDER_NAME_BYTES {
                return Err("tool title is empty or too long".to_string());
            }
            validate_text_controls(title, "tool title")?;
        }
        if let Some(description) = tool.description.as_deref() {
            if description.len() > max_description_bytes {
                return Err(format!(
                    "tool '{}' description exceeds maximum {} bytes",
                    tool.name, max_description_bytes
                ));
            }
            validate_text_controls(description, "tool description")?;
        }
        validate_schema_observation(&tool.schema_observation())?;
        if let Some(meta) = tool.meta.as_ref() {
            if !meta.is_object() {
                return Err("tool _meta must be a JSON object".to_string());
            }
            validate_json_value(meta, MCP_GATEWAY_MAX_SCHEMA_BYTES, "tool _meta")?;
        }
    }
    Ok(())
}

pub fn validate_schema_observation(
    observation: &McpGatewaySchemaObservation,
) -> Result<(), String> {
    if !observation.input_schema.is_object() {
        return Err("tool inputSchema must be a JSON object".to_string());
    }
    validate_json_value(
        &observation.input_schema,
        MCP_GATEWAY_MAX_SCHEMA_BYTES,
        "tool inputSchema",
    )?;
    if let Some(output_schema) = observation.output_schema.as_ref() {
        if !output_schema.is_object() {
            return Err("tool outputSchema must be a JSON object".to_string());
        }
        validate_json_value(
            output_schema,
            MCP_GATEWAY_MAX_SCHEMA_BYTES,
            "tool outputSchema",
        )?;
    }
    if let Some(annotations) = observation.annotations.as_ref() {
        if !annotations.is_object() {
            return Err("tool annotations must be a JSON object".to_string());
        }
        validate_json_value(
            annotations,
            MCP_GATEWAY_MAX_SCHEMA_BYTES,
            "tool annotations",
        )?;
    }
    Ok(())
}

pub fn validate_tool_result(result: &McpGatewayToolResult) -> Result<(), String> {
    if result.content.len() > MCP_GATEWAY_MAX_CONTENT_ITEMS {
        return Err(format!(
            "tool result content exceeds maximum {} items",
            MCP_GATEWAY_MAX_CONTENT_ITEMS
        ));
    }
    let mut text_bytes = 0usize;
    let mut image_bytes = 0usize;
    let mut image_base64_bytes = 0usize;
    let mut resource_bytes = 0usize;
    let mut resource_base64_bytes = 0usize;
    for content in &result.content {
        match content {
            McpGatewayContent::Text { text } => {
                if text.len() > MCP_GATEWAY_MAX_TEXT_CONTENT_BYTES {
                    return Err(format!(
                        "tool result text exceeds maximum {} bytes",
                        MCP_GATEWAY_MAX_TEXT_CONTENT_BYTES
                    ));
                }
                validate_text_controls(text, "tool result text")?;
                text_bytes = text_bytes.saturating_add(text.len());
            }
            McpGatewayContent::Image { data, mime_type } => {
                if data.is_empty() || data.len() > MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES {
                    return Err(format!(
                        "tool result image base64 must contain 1..={} bytes",
                        MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES
                    ));
                }
                if mime_type.is_empty()
                    || mime_type.len() > MCP_GATEWAY_MAX_IMAGE_MIME_BYTES
                    || mime_type.chars().any(char::is_control)
                {
                    return Err("tool result image mimeType is invalid".to_string());
                }
                if !matches!(
                    mime_type.as_str(),
                    "image/png" | "image/jpeg" | "image/webp"
                ) {
                    return Err(format!(
                        "tool result image mimeType '{mime_type}' is unsupported"
                    ));
                }
                let decoded = general_purpose::STANDARD
                    .decode(data.as_bytes())
                    .map_err(|_| {
                        "tool result image data is not valid standard base64".to_string()
                    })?;
                if decoded.is_empty() || decoded.len() > MCP_GATEWAY_MAX_IMAGE_BYTES {
                    return Err(format!(
                        "tool result image exceeds maximum {} decoded bytes",
                        MCP_GATEWAY_MAX_IMAGE_BYTES
                    ));
                }
                let detected_mime = sniff_supported_image_mime(&decoded).ok_or_else(|| {
                    "tool result image data is not a supported PNG, JPEG, or WebP image".to_string()
                })?;
                if detected_mime != mime_type {
                    return Err(format!(
                        "tool result image mimeType '{mime_type}' does not match decoded content '{detected_mime}'"
                    ));
                }
                image_bytes = image_bytes.saturating_add(decoded.len());
                image_base64_bytes = image_base64_bytes.saturating_add(data.len());
                if image_bytes > MCP_GATEWAY_MAX_IMAGE_BYTES
                    || image_base64_bytes > MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES
                {
                    return Err(format!(
                        "tool result images exceed aggregate maximum {} decoded bytes",
                        MCP_GATEWAY_MAX_IMAGE_BYTES
                    ));
                }
            }
            McpGatewayContent::EmbeddedResource {
                resource,
                annotations,
                meta,
            } => {
                if let Some(annotations) = annotations.as_ref() {
                    validate_json_value(
                        &Value::Object(annotations.clone()),
                        MCP_GATEWAY_MAX_RESULT_BYTES,
                        "tool result embedded resource annotations",
                    )?;
                }
                if let Some(meta) = meta.as_ref() {
                    validate_json_value(
                        &Value::Object(meta.clone()),
                        MCP_GATEWAY_MAX_RESULT_BYTES,
                        "tool result embedded resource _meta",
                    )?;
                }
                let resource_value = serde_json::to_value(content).map_err(|_| {
                    "tool result embedded resource could not be serialized".to_string()
                })?;
                let mut bounded_resource_value = resource_value;
                if let Some(resource_object) = bounded_resource_value
                    .get_mut("resource")
                    .and_then(Value::as_object_mut)
                {
                    if resource_object.contains_key("blob") {
                        resource_object.insert("blob".to_string(), Value::String(String::new()));
                    }
                }
                validate_json_value(
                    &bounded_resource_value,
                    MCP_GATEWAY_MAX_RESULT_BYTES,
                    "tool result embedded resource",
                )?;
                let (uri, mime_type, resource_meta) = match resource {
                    McpGatewayResourceContents::Text(contents) => {
                        if contents.text.len() > MCP_GATEWAY_MAX_RESOURCE_BYTES {
                            return Err(format!(
                                "tool result embedded resource text exceeds maximum {} bytes",
                                MCP_GATEWAY_MAX_RESOURCE_BYTES
                            ));
                        }
                        validate_text_controls(
                            &contents.text,
                            "tool result embedded resource text",
                        )?;
                        text_bytes = text_bytes.saturating_add(contents.text.len());
                        (
                            contents.uri.as_str(),
                            contents.mime_type.as_deref(),
                            contents.meta.as_ref(),
                        )
                    }
                    McpGatewayResourceContents::Blob(contents) => {
                        if contents.blob.is_empty()
                            || contents.blob.len() > MCP_GATEWAY_MAX_RESOURCE_BASE64_BYTES
                        {
                            return Err(format!(
                                "tool result embedded resource Base64 must contain 1..={} bytes",
                                MCP_GATEWAY_MAX_RESOURCE_BASE64_BYTES
                            ));
                        }
                        let decoded = general_purpose::STANDARD
                            .decode(contents.blob.as_bytes())
                            .map_err(|_| {
                                "tool result embedded resource blob is not valid standard Base64"
                                    .to_string()
                            })?;
                        if decoded.is_empty() || decoded.len() > MCP_GATEWAY_MAX_RESOURCE_BYTES {
                            return Err(format!(
                                "tool result embedded resource exceeds maximum {} decoded bytes",
                                MCP_GATEWAY_MAX_RESOURCE_BYTES
                            ));
                        }
                        resource_bytes = resource_bytes.saturating_add(decoded.len());
                        resource_base64_bytes =
                            resource_base64_bytes.saturating_add(contents.blob.len());
                        if resource_bytes > MCP_GATEWAY_MAX_RESOURCE_BYTES
                            || resource_base64_bytes > MCP_GATEWAY_MAX_RESOURCE_BASE64_BYTES
                        {
                            return Err(format!(
                                "tool result embedded resources exceed aggregate maximum {} decoded bytes",
                                MCP_GATEWAY_MAX_RESOURCE_BYTES
                            ));
                        }
                        (
                            contents.uri.as_str(),
                            contents.mime_type.as_deref(),
                            contents.meta.as_ref(),
                        )
                    }
                };
                if uri.is_empty() || uri.len() > MCP_GATEWAY_MAX_RESOURCE_URI_BYTES {
                    return Err(
                        "tool result embedded resource URI is empty or too long".to_string()
                    );
                }
                validate_text_controls(uri, "tool result embedded resource URI")?;
                if let Some(mime_type) = mime_type {
                    if mime_type.is_empty()
                        || mime_type.len() > MCP_GATEWAY_MAX_RESOURCE_MIME_BYTES
                        || mime_type.chars().any(char::is_control)
                    {
                        return Err("tool result embedded resource mimeType is invalid".to_string());
                    }
                }
                if let Some(meta) = resource_meta {
                    validate_json_value(
                        &Value::Object(meta.clone()),
                        MCP_GATEWAY_MAX_RESULT_BYTES,
                        "tool result embedded resource contents _meta",
                    )?;
                }
            }
            McpGatewayContent::ResourceLink {
                uri,
                name,
                title,
                description,
                mime_type,
                ..
            } => {
                for text in [
                    Some(uri),
                    Some(name),
                    title.as_ref(),
                    description.as_ref(),
                    mime_type.as_ref(),
                ]
                .into_iter()
                .flatten()
                {
                    validate_text_controls(text, "tool result resource link")?;
                }
                // Links and their metadata share the existing non-image budget.
                // Forward the URI as data; the gateway does not dereference it.
                let value = serde_json::to_value(content)
                    .map_err(|_| "tool result resource link could not be serialized".to_string())?;
                validate_json_value(
                    &value,
                    MCP_GATEWAY_MAX_RESULT_BYTES,
                    "tool result resource link",
                )?;
            }
        }
    }
    if let Some(structured) = result.structured_content.as_ref() {
        if !structured.is_object() {
            return Err("structured tool result must be a JSON object".to_string());
        }
        validate_json_value(
            structured,
            MCP_GATEWAY_MAX_STRUCTURED_CONTENT_BYTES,
            "structured tool result",
        )?;
    }
    let encoded = serde_json::to_vec(result)
        .map_err(|_| "tool result could not be serialized".to_string())?;
    let separately_bounded_base64_bytes = image_base64_bytes.saturating_add(resource_base64_bytes);
    let non_image_wire_bytes = encoded
        .len()
        .saturating_sub(separately_bounded_base64_bytes);
    if encoded.len() > MCP_GATEWAY_MAX_RESULT_WIRE_BYTES
        || non_image_wire_bytes > MCP_GATEWAY_MAX_RESULT_BYTES
        || text_bytes > MCP_GATEWAY_MAX_RESULT_BYTES
    {
        return Err(format!(
            "tool result exceeds maximum {} non-image bytes plus separately bounded image and resource data",
            MCP_GATEWAY_MAX_RESULT_BYTES
        ));
    }
    Ok(())
}

/// Finite negotiated-version vocabulary for current gateway diagnostics.
/// Shared with the Server projection; legacy inbound diagnostics remain bounded.
pub fn is_supported_diagnostic_protocol_version(version: &str) -> bool {
    matches!(
        version,
        "2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25"
    )
}

fn validate_provider_diagnostics(
    diagnostics: &McpGatewayProviderDiagnostics,
) -> Result<(), String> {
    let is_remote_http = diagnostics.transport == Some(McpGatewayTransportKind::StreamableHttp);
    if is_remote_http {
        if diagnostics.process_alive {
            return Err(
                "remote HTTP provider diagnostics must not report a live local process".to_string(),
            );
        }
    } else if diagnostics.transport_connected && !diagnostics.process_alive {
        return Err(
            "provider diagnostics report a connected transport without a live process".to_string(),
        );
    }
    if diagnostics.protocol_initialized && !diagnostics.transport_connected {
        return Err(
            "provider diagnostics report initialization without a connected transport".to_string(),
        );
    }
    if diagnostics.tools_discovered && !diagnostics.protocol_initialized {
        return Err("provider diagnostics report tools before protocol initialization".to_string());
    }
    // Keep the bounded legacy shape readable; the generation field marks
    // the stronger lifecycle and business-success contract of new Runners.
    if let Some(generation) = diagnostics.connection_generation {
        use McpGatewayProviderPhase::*;
        let p = diagnostics.process_alive;
        let t = diagnostics.transport_connected;
        let i = diagnostics.protocol_initialized;
        let d = diagnostics.tools_discovered;
        let valid = if is_remote_http {
            match diagnostics.phase {
                Configured | Spawning => !p && !t && !i && !d,
                Spawned => false,
                Initializing => !p && t && !i && !d,
                Initialized | Listing => !p && t && i && !d,
                Ready | Calling => !p && t && i && d,
                Failed | Retired => !p && !t && !i && !d,
            }
        } else {
            match diagnostics.phase {
                Configured | Spawning => !p && !t && !i && !d,
                Spawned => p && !t && !i && !d,
                Initializing => p && t && !i && !d,
                Initialized | Listing => p && t && i && !d,
                Ready | Calling => p && t && i && d,
                Failed | Retired => !t && !i && !d,
            }
        };
        let generation_valid = if generation == 0 {
            matches!(diagnostics.phase, Configured | Retired)
                && !p
                && diagnostics.negotiated_protocol_version.is_none()
                && match (
                    diagnostics.phase,
                    diagnostics.failure_stage.as_deref(),
                    diagnostics.error_code.as_deref(),
                ) {
                    (Configured | Retired, None, None) => true,
                    // A poisoned local admission/session lock can retire an
                    // unstarted instance; it is not a dispatched MCP failure.
                    (Retired, Some("idle"), Some("provider_unavailable")) => true,
                    _ => false,
                }
        } else {
            diagnostics.phase != Configured
        };
        if !valid || !generation_valid {
            return Err("provider diagnostics phase contradicts current facts".to_string());
        }
        match (
            diagnostics.last_successful_call_unix_ms,
            diagnostics.last_successful_call_generation,
        ) {
            (None, None) => {}
            (Some(_), Some(success_generation))
                if success_generation > 0 && success_generation <= generation => {}
            _ => return Err("provider diagnostics success generation is invalid".to_string()),
        }
        // Generation-bearing snapshots describe one current connection plus
        // an optional historical successful call, not independent field flags.
        // A Busy response is subject to exactly the same lifecycle facts.
        let stage = diagnostics.failure_stage.as_deref();
        let code = diagnostics.error_code.as_deref();
        let has_version = diagnostics.negotiated_protocol_version.is_some();
        let current_success = diagnostics.last_successful_call_generation == Some(generation);
        let no_failure = stage.is_none() && code.is_none();
        let transport_failure = matches!(
            code,
            Some(
                "provider_eof"
                    | "provider_malformed_json"
                    | "provider_message_too_large"
                    | "provider_stdout_failed"
                    | "provider_stdin_failed"
                    | "provider_notification_flood"
                    | "provider_protocol_version_unsupported"
            )
        ) || (is_remote_http
            && matches!(
                code,
                Some(
                    "provider_endpoint_blocked"
                        | "provider_dns_failed"
                        | "provider_tls_failed"
                        | "provider_redirect_blocked"
                        | "provider_http_auth_failed"
                        | "provider_http_error"
                        | "provider_header_invalid"
                        | "provider_http_client_unavailable"
                )
            ));
        let list_rejection = stage == Some("tools_list")
            && matches!(
                code,
                Some("invalid_provider_tools" | "provider_pagination_limit" | "provider_rpc_error")
            );
        let call_rejection = stage == Some("tools_call")
            && matches!(
                code,
                Some(
                    "invalid_provider_result"
                        | "unsupported_provider_content"
                        | "provider_business_error"
                        | "provider_rpc_error"
                        | "provider_pagination_limit"
                )
            );
        let joint_valid = match diagnostics.phase {
            Configured | Spawning | Spawned | Initializing => {
                !has_version && !current_success && no_failure
            }
            Initialized => has_version && (no_failure || list_rejection),
            Listing => has_version && (no_failure || list_rejection || call_rejection),
            Ready => has_version && (no_failure || call_rejection),
            Calling => has_version && no_failure,
            Failed | Retired => {
                // A terminal event can precede projection of a valid initialize
                // or call response. Preserve real negotiated/history facts.
                let terminal_failure = match stage {
                    Some("spawn") => {
                        !has_version
                            && !current_success
                            && (transport_failure
                                || (is_remote_http && code == Some("provider_timeout"))
                                || matches!(
                                    code,
                                    Some(
                                        "provider_stdio_unavailable"
                                            | "provider_reader_unavailable"
                                            | "provider_writer_unavailable"
                                            | "provider_runtime_unavailable"
                                    )
                                )
                                || (!p
                                    && matches!(
                                        code,
                                        Some(
                                            "provider_env_forbidden"
                                                | "provider_env_missing"
                                                | "provider_cwd_invalid"
                                                | "provider_cwd_unavailable"
                                                | "provider_spawn_failed"
                                        )
                                    )))
                    }
                    Some("initialize") => {
                        !current_success
                            && (transport_failure
                                || (!has_version
                                    && matches!(
                                        code,
                                        Some("provider_initialize_invalid" | "provider_timeout")
                                    )))
                    }
                    Some("tools_list" | "tools_call") => {
                        has_version
                            && (transport_failure
                                || matches!(
                                    code,
                                    Some(
                                        "provider_timeout"
                                            | "provider_cancelled"
                                            | "provider_protocol_error"
                                    )
                                ))
                    }
                    Some("idle") => {
                        // Local lock poison can occur before negotiation. Idle
                        // timeout here denotes an explicit operation budget,
                        // never expiration caused by passive silence.
                        code == Some("provider_unavailable")
                            || (has_version
                                && (transport_failure || code == Some("provider_timeout")))
                    }
                    _ => false,
                };
                (!current_success || has_version)
                    && (terminal_failure
                        || (diagnostics.phase == Retired
                            && (no_failure || (has_version && (list_rejection || call_rejection)))))
            }
        };
        if !joint_valid {
            return Err("provider diagnostics lifecycle facts are inconsistent".to_string());
        }
    } else if diagnostics.last_successful_call_generation.is_some() {
        return Err(
            "provider diagnostics success generation requires connection generation".to_string(),
        );
    }
    if let Some(version) = diagnostics.negotiated_protocol_version.as_deref() {
        let valid = if diagnostics.connection_generation.is_some() {
            is_supported_diagnostic_protocol_version(version)
        } else {
            !version.is_empty()
                && version.len() <= 32
                && version
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
        };
        if !valid {
            return Err("provider diagnostics protocol version is invalid".to_string());
        }
    }
    if let Some(stage) = diagnostics.failure_stage.as_deref() {
        validate_identifier(stage, "provider diagnostics failure stage", 32, true)?;
    }
    if let Some(code) = diagnostics.error_code.as_deref() {
        validate_identifier(code, "provider diagnostics error code", 80, true)?;
    }
    if let Some(stderr) = diagnostics.stderr_tail.as_deref() {
        if stderr.len() > MCP_GATEWAY_MAX_PROVIDER_STDERR_BYTES
            || stderr.lines().count() > MCP_GATEWAY_MAX_PROVIDER_STDERR_LINES
        {
            return Err("provider diagnostics stderr tail exceeds its bounded size".to_string());
        }
        validate_text_controls(stderr, "provider diagnostics stderr tail")?;
    }
    let encoded = serde_json::to_vec(diagnostics)
        .map_err(|_| "provider diagnostics could not be serialized".to_string())?;
    if encoded.len() > MCP_GATEWAY_MAX_PROVIDER_DIAGNOSTICS_BYTES {
        return Err("provider diagnostics exceed their bounded wire size".to_string());
    }
    Ok(())
}

fn sniff_supported_image_mime(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if data.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

pub fn validate_json_value(value: &Value, max_bytes: usize, field: &str) -> Result<(), String> {
    let encoded =
        serde_json::to_vec(value).map_err(|_| format!("{field} could not be serialized"))?;
    if encoded.len() > max_bytes {
        return Err(format!("{field} exceeds maximum {max_bytes} bytes"));
    }
    let mut nodes = 0usize;
    validate_json_node(value, 0, &mut nodes, field)
}

fn validate_json_node(
    value: &Value,
    depth: usize,
    nodes: &mut usize,
    field: &str,
) -> Result<(), String> {
    if depth > MCP_GATEWAY_MAX_JSON_DEPTH {
        return Err(format!(
            "{field} exceeds maximum JSON depth {}",
            MCP_GATEWAY_MAX_JSON_DEPTH
        ));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MCP_GATEWAY_MAX_JSON_NODES {
        return Err(format!(
            "{field} exceeds maximum JSON node count {}",
            MCP_GATEWAY_MAX_JSON_NODES
        ));
    }
    match value {
        Value::String(text) => {
            if text.len() > MCP_GATEWAY_MAX_JSON_STRING_BYTES {
                return Err(format!(
                    "{field} contains a string larger than {} bytes",
                    MCP_GATEWAY_MAX_JSON_STRING_BYTES
                ));
            }
        }
        Value::Array(values) => {
            for value in values {
                validate_json_node(value, depth + 1, nodes, field)?;
            }
        }
        Value::Object(values) => {
            for (key, value) in values {
                if key.len() > 1_024 || key.chars().any(char::is_control) {
                    return Err(format!("{field} contains an invalid object key"));
                }
                validate_json_node(value, depth + 1, nodes, field)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

fn validate_text_controls(value: &str, field: &str) -> Result<(), String> {
    if value
        .chars()
        .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
    {
        return Err(format!("{field} contains unsupported control characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_aware_response_matrix_and_independent_capabilities() {
        let list = McpGatewayRequest::ToolsList {
            provider_id: "provider".into(),
            provider_instance_id: "instance".into(),
        };
        let status = McpGatewayRequest::ProviderStatus {
            provider_id: "provider".into(),
            provider_instance_id: "instance".into(),
            include_diagnostics: false,
            allow_remote_diagnostics: false,
        };
        let call = |links, resources| McpGatewayRequest::ToolsCall {
            provider_id: "provider".into(),
            provider_instance_id: "instance".into(),
            name: "echo".into(),
            arguments: json!({}),
            expected_schema: McpGatewaySchemaObservation {
                input_schema: json!({"type":"object"}),
                output_schema: None,
                annotations: None,
            },
            allow_resource_links: links,
            allow_embedded_resources: resources,
        };
        let result = |raw: Value| {
            McpGatewayResponse::success(McpGatewayResponsePayload::ToolResult {
                result: serde_json::from_value(raw).unwrap(),
            })
        };
        let responses = [
            McpGatewayResponse::success(McpGatewayResponsePayload::Tools { tools: vec![] }),
            McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
                state: McpGatewayProviderState::NeverStarted,
                diagnostics: None,
            }),
            result(json!({"content":[{"type":"text","text":"business error"}],"isError":true})),
        ];
        for (i, request) in [list, status.clone(), call(false, false)]
            .iter()
            .enumerate()
        {
            for (j, response) in responses.iter().enumerate() {
                assert_eq!(
                    validate_response_for_request(request, response).is_ok(),
                    i == j
                );
            }
        }
        let diagnostics = McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
            state: McpGatewayProviderState::NeverStarted,
            diagnostics: Some(McpGatewayProviderDiagnostics::default()),
        });
        assert!(validate_response_for_request(&status, &diagnostics).is_err());
        let status_with = McpGatewayRequest::ProviderStatus {
            provider_id: "provider".into(),
            provider_instance_id: "instance".into(),
            include_diagnostics: true,
            allow_remote_diagnostics: false,
        };
        assert!(validate_response_for_request(&status_with, &diagnostics).is_ok());

        let remote_diagnostics =
            McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
                state: McpGatewayProviderState::Healthy,
                diagnostics: Some(McpGatewayProviderDiagnostics {
                    phase: McpGatewayProviderPhase::Ready,
                    transport: Some(McpGatewayTransportKind::StreamableHttp),
                    process_alive: false,
                    transport_connected: true,
                    protocol_initialized: true,
                    tools_discovered: true,
                    negotiated_protocol_version: Some("2025-11-25".into()),
                    connection_generation: Some(1),
                    ..Default::default()
                }),
            });
        // Older Server without remote diagnostics opt-in must reject remote transport diagnostics.
        assert!(validate_response_for_request(&status_with, &remote_diagnostics).is_err());
        let status_with_remote = McpGatewayRequest::ProviderStatus {
            provider_id: "provider".into(),
            provider_instance_id: "instance".into(),
            include_diagnostics: true,
            allow_remote_diagnostics: true,
        };
        assert!(validate_response_for_request(&status_with_remote, &remote_diagnostics).is_ok());

        // Remote HTTP diagnostics must never claim process_alive = true.
        let invalid_remote =
            McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
                state: McpGatewayProviderState::Healthy,
                diagnostics: Some(McpGatewayProviderDiagnostics {
                    phase: McpGatewayProviderPhase::Ready,
                    transport: Some(McpGatewayTransportKind::StreamableHttp),
                    process_alive: true,
                    transport_connected: true,
                    protocol_initialized: true,
                    tools_discovered: true,
                    negotiated_protocol_version: Some("2025-11-25".into()),
                    connection_generation: Some(1),
                    ..Default::default()
                }),
            });
        assert!(validate_response_for_request(&status_with_remote, &invalid_remote).is_err());

        let link = result(
            json!({"content":[{"type":"resource_link","uri":"file:///synthetic.txt","name":"synthetic.txt"}],"isError":false}),
        );
        let resource = result(
            json!({"content":[{"type":"resource","resource":{"uri":"file:///synthetic.txt","text":"synthetic","mimeType":"text/plain"}}],"isError":false}),
        );
        for links in [false, true] {
            for resources in [false, true] {
                let request = call(links, resources);
                assert_eq!(
                    validate_response_for_request(&request, &link).is_ok(),
                    links
                );
                assert_eq!(
                    validate_response_for_request(&request, &resource).is_ok(),
                    resources
                );
            }
        }
    }

    #[test]
    fn rejects_recursive_and_excessive_values() {
        let mut value = json!({});
        for _ in 0..=MCP_GATEWAY_MAX_JSON_DEPTH {
            value = json!({"next": value});
        }
        assert!(
            validate_json_value(&value, MCP_GATEWAY_MAX_SCHEMA_BYTES, "schema")
                .unwrap_err()
                .contains("depth")
        );

        let arguments = json!({"value": "x".repeat(MCP_GATEWAY_MAX_ARGUMENT_BYTES)});
        assert!(
            validate_json_value(&arguments, MCP_GATEWAY_MAX_ARGUMENT_BYTES, "arguments").is_err()
        );
    }

    #[test]
    fn tool_result_bounds_keep_non_image_limits_and_add_narrow_image_budget() {
        assert_eq!(MCP_GATEWAY_MAX_ARGUMENT_BYTES, 64 * 1024);
        assert_eq!(MCP_GATEWAY_MAX_SCHEMA_BYTES, 64 * 1024);
        assert_eq!(MCP_GATEWAY_MAX_TEXT_CONTENT_BYTES, 512 * 1024);
        assert_eq!(MCP_GATEWAY_MAX_STRUCTURED_CONTENT_BYTES, 512 * 1024);
        assert_eq!(MCP_GATEWAY_MAX_RESULT_BYTES, 512 * 1024);
        assert_eq!(MCP_GATEWAY_MAX_JSON_STRING_BYTES, 512 * 1024);
        assert_eq!(MCP_GATEWAY_MAX_MESSAGE_BYTES, 1024 * 1024);
        assert_eq!(MCP_GATEWAY_MAX_IMAGE_BYTES, 4 * 1024 * 1024);
        assert_eq!(MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES, 5_592_408);
        assert!(
            MCP_GATEWAY_MAX_PROVIDER_MESSAGE_BYTES
                < crate::runner_protocol::RUNNER_ENVELOPE_MAX_BYTES
        );
        assert!(
            MCP_GATEWAY_MAX_TOOL_RESULT_MESSAGE_BYTES
                < crate::runner_protocol::RUNNER_ENVELOPE_MAX_BYTES
        );

        let large_text = McpGatewayToolResult {
            content: vec![McpGatewayContent::Text {
                text: "x".repeat(384 * 1024),
            }],
            structured_content: None,
            is_error: false,
        };
        validate_tool_result(&large_text).unwrap();

        let large_structured = McpGatewayToolResult {
            content: vec![],
            structured_content: Some(json!({"payload": "x".repeat(384 * 1024)})),
            is_error: false,
        };
        validate_tool_result(&large_structured).unwrap();

        let aggregate_oversized = McpGatewayToolResult {
            content: vec![McpGatewayContent::Text {
                text: "x".repeat(300 * 1024),
            }],
            structured_content: Some(json!({"payload": "y".repeat(300 * 1024)})),
            is_error: false,
        };
        assert!(validate_tool_result(&aggregate_oversized).is_err());

        let oversized_text = McpGatewayToolResult {
            content: vec![McpGatewayContent::Text {
                text: "x".repeat(MCP_GATEWAY_MAX_TEXT_CONTENT_BYTES + 1),
            }],
            structured_content: None,
            is_error: false,
        };
        assert!(validate_tool_result(&oversized_text).is_err());

        let oversized_structured = McpGatewayToolResult {
            content: vec![],
            structured_content: Some(json!({
                "payload": "x".repeat(MCP_GATEWAY_MAX_STRUCTURED_CONTENT_BYTES + 1)
            })),
            is_error: false,
        };
        assert!(validate_tool_result(&oversized_structured).is_err());

        let oversized_arguments = json!({"value": "x".repeat(MCP_GATEWAY_MAX_ARGUMENT_BYTES)});
        assert!(validate_json_value(
            &oversized_arguments,
            MCP_GATEWAY_MAX_ARGUMENT_BYTES,
            "arguments"
        )
        .is_err());
        let oversized_schema = json!({"description": "x".repeat(MCP_GATEWAY_MAX_SCHEMA_BYTES)});
        assert!(
            validate_json_value(&oversized_schema, MCP_GATEWAY_MAX_SCHEMA_BYTES, "schema").is_err()
        );
    }

    #[test]
    fn image_content_round_trips_standard_wire_for_supported_mimes() {
        for (mime_type, data) in [
            ("image/png", "iVBORw0KGgo="),
            ("image/jpeg", "/9j/"),
            ("image/webp", "UklGRgAAAABXRUJQ"),
        ] {
            let result = McpGatewayToolResult {
                content: vec![McpGatewayContent::Image {
                    data: data.to_string(),
                    mime_type: mime_type.to_string(),
                }],
                structured_content: None,
                is_error: false,
            };
            validate_tool_result(&result).unwrap();
            let wire = serde_json::to_value(&result).unwrap();
            assert_eq!(wire["content"][0]["type"], "image");
            assert_eq!(wire["content"][0]["data"], data);
            assert_eq!(wire["content"][0]["mimeType"], mime_type);
            assert!(wire["content"][0].get("mime_type").is_none());
            let decoded: McpGatewayToolResult = serde_json::from_value(wire).unwrap();
            assert_eq!(decoded, result);
        }
    }

    #[test]
    fn image_validation_rejects_bad_base64_mime_and_decoded_or_aggregate_oversize() {
        let invalid = |data: String, mime_type: &str| McpGatewayToolResult {
            content: vec![McpGatewayContent::Image {
                data,
                mime_type: mime_type.to_string(),
            }],
            structured_content: None,
            is_error: false,
        };
        assert!(
            validate_tool_result(&invalid("%%%".to_string(), "image/png"))
                .unwrap_err()
                .contains("base64")
        );
        assert!(
            validate_tool_result(&invalid("AA==".to_string(), "text/plain"))
                .unwrap_err()
                .contains("mimeType")
        );
        assert!(
            validate_tool_result(&invalid("iVBORw0KGgo=".to_string(), "image/jpeg"))
                .unwrap_err()
                .contains("does not match")
        );

        let mut max_image_bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        max_image_bytes.resize(MCP_GATEWAY_MAX_IMAGE_BYTES, 0);
        let max_image = general_purpose::STANDARD.encode(max_image_bytes);
        assert_eq!(max_image.len(), MCP_GATEWAY_MAX_IMAGE_BASE64_BYTES);
        let max_result = invalid(max_image, "image/png");
        validate_tool_result(&max_result).unwrap();
        validate_response(&McpGatewayResponse::success(
            McpGatewayResponsePayload::ToolResult { result: max_result },
        ))
        .unwrap();

        let oversized =
            general_purpose::STANDARD.encode(vec![0u8; MCP_GATEWAY_MAX_IMAGE_BYTES + 1]);
        assert!(validate_tool_result(&invalid(oversized, "image/png")).is_err());

        let non_image_over_budget = McpGatewayToolResult {
            content: vec![
                McpGatewayContent::Text {
                    text: "t".repeat(300 * 1024),
                },
                McpGatewayContent::Image {
                    data: "iVBORw0KGgo=".to_string(),
                    mime_type: "image/png".to_string(),
                },
            ],
            structured_content: Some(json!({"payload": "s".repeat(300 * 1024)})),
            is_error: false,
        };
        assert!(validate_tool_result(&non_image_over_budget)
            .unwrap_err()
            .contains("non-image"));

        let first_image_bytes = MCP_GATEWAY_MAX_IMAGE_BYTES / 2;
        let second_image_bytes = MCP_GATEWAY_MAX_IMAGE_BYTES - first_image_bytes + 1;
        let mut png_chunk = b"\x89PNG\r\n\x1a\n".to_vec();
        png_chunk.resize(first_image_bytes, 0);
        let mut jpeg_chunk = vec![0xff, 0xd8, 0xff];
        jpeg_chunk.resize(second_image_bytes, 0);
        let aggregate = McpGatewayToolResult {
            content: vec![
                McpGatewayContent::Image {
                    data: general_purpose::STANDARD.encode(png_chunk),
                    mime_type: "image/png".to_string(),
                },
                McpGatewayContent::Image {
                    data: general_purpose::STANDARD.encode(jpeg_chunk),
                    mime_type: "image/jpeg".to_string(),
                },
            ],
            structured_content: None,
            is_error: false,
        };
        assert!(validate_tool_result(&aggregate)
            .unwrap_err()
            .contains("aggregate maximum"));
    }

    #[test]
    fn resource_link_metadata_shares_non_image_and_json_structure_bounds() {
        let raw = json!({
            "content": [{
                "type": "resource_link", "uri": "blockbench://project/model.bbmodel",
                "name": "model.bbmodel", "description": "x".repeat(300 * 1024),
                "_meta": {"providerExtension": true}
            }],
            "isError": false
        });
        let result: McpGatewayToolResult = serde_json::from_value(raw.clone()).unwrap();
        validate_tool_result(&result).unwrap();
        assert_eq!(serde_json::to_value(&result).unwrap(), raw);

        let mut aggregate = result.clone();
        aggregate.content.push(McpGatewayContent::Text {
            text: "x".repeat(300 * 1024),
        });
        assert!(validate_tool_result(&aggregate)
            .unwrap_err()
            .contains("non-image"));

        let mut deep = raw.clone();
        let mut metadata = json!({});
        for _ in 0..=MCP_GATEWAY_MAX_JSON_DEPTH {
            metadata = json!({"next": metadata});
        }
        deep["content"][0]["_meta"] = metadata;
        let result = serde_json::from_value(deep).unwrap();
        assert!(validate_tool_result(&result).unwrap_err().contains("depth"));

        let mut wide = raw;
        wide["content"][0]["_meta"] = json!({"values": vec![0; MCP_GATEWAY_MAX_JSON_NODES]});
        let result = serde_json::from_value(wide).unwrap();
        assert!(validate_tool_result(&result)
            .unwrap_err()
            .contains("node count"));
    }

    #[test]
    fn mixed_text_image_and_structured_content_preserve_order_and_budget() {
        let result = McpGatewayToolResult {
            content: vec![
                McpGatewayContent::Text {
                    text: "before".to_string(),
                },
                McpGatewayContent::Image {
                    data: "iVBORw0KGgo=".to_string(),
                    mime_type: "image/png".to_string(),
                },
                McpGatewayContent::Text {
                    text: "after".to_string(),
                },
            ],
            structured_content: Some(json!({"kind": "mixed"})),
            is_error: true,
        };
        validate_tool_result(&result).unwrap();
        let wire = serde_json::to_value(&result).unwrap();
        assert_eq!(wire["content"][0]["text"], "before");
        assert_eq!(wire["content"][1]["type"], "image");
        assert_eq!(wire["content"][2]["text"], "after");
        assert_eq!(wire["structuredContent"]["kind"], "mixed");
        assert_eq!(wire["isError"], true);
    }

    #[test]
    fn provider_status_wire_is_bounded_and_contains_no_local_process_details() {
        let request = McpGatewayRequest::ProviderStatus {
            provider_id: "provider".to_string(),
            provider_instance_id: "instance".to_string(),
            include_diagnostics: false,
            allow_remote_diagnostics: false,
        };
        validate_request(&request).unwrap();
        let encoded = serde_json::to_value(&request).unwrap();
        assert_eq!(encoded["operation"], "provider_status");
        assert!(encoded.get("pid").is_none());
        assert!(encoded.get("executable").is_none());

        let response = McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
            state: McpGatewayProviderState::NeverStarted,
            diagnostics: None,
        });
        validate_response(&response).unwrap();
        let encoded = serde_json::to_value(response).unwrap();
        assert_eq!(encoded["payload"]["state"], "never_started");
    }

    #[test]
    fn resource_link_wire_opt_in_defaults_off_for_older_servers() {
        let legacy = json!({
            "operation": "tools_call",
            "provider_id": "p",
            "provider_instance_id": "i",
            "name": "t",
            "arguments": {},
            "expected_schema": {"inputSchema": {"type": "object"}}
        });
        let request: McpGatewayRequest = serde_json::from_value(legacy.clone()).unwrap();
        assert!(matches!(
            request,
            McpGatewayRequest::ToolsCall {
                allow_resource_links: false,
                allow_embedded_resources: false,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(request).unwrap(), legacy);

        let mut enabled = legacy;
        enabled["allow_resource_links"] = json!(true);
        let request: McpGatewayRequest = serde_json::from_value(enabled.clone()).unwrap();
        assert!(matches!(
            request,
            McpGatewayRequest::ToolsCall {
                allow_resource_links: true,
                ..
            }
        ));
        assert_eq!(serde_json::to_value(request).unwrap(), enabled);
    }

    #[test]
    fn embedded_resource_content_preserves_text_and_blob_shapes_with_separate_bounds() {
        let text_content = McpGatewayContent::EmbeddedResource {
            resource: McpGatewayResourceContents::Text(McpGatewayTextResourceContents {
                uri: "https://github.com/example/repo/blob/main/README.md".to_string(),
                mime_type: Some("text/plain".to_string()),
                text: "repository read result".to_string(),
                meta: Some(serde_json::Map::from_iter([(
                    "provider".to_string(),
                    json!("github"),
                )])),
            }),
            annotations: None,
            meta: None,
        };
        let blob_content = McpGatewayContent::EmbeddedResource {
            resource: McpGatewayResourceContents::Blob(McpGatewayBlobResourceContents {
                uri: "https://github.com/example/repo/blob/main/archive.bin".to_string(),
                mime_type: Some("application/octet-stream".to_string()),
                blob: general_purpose::STANDARD.encode(b"binary payload"),
                meta: None,
            }),
            annotations: None,
            meta: None,
        };
        let result = McpGatewayToolResult {
            content: vec![text_content, blob_content],
            structured_content: None,
            is_error: false,
        };
        validate_tool_result(&result).unwrap();
        let wire = serde_json::to_value(result).unwrap();
        assert_eq!(wire["content"][0]["type"], "resource");
        assert_eq!(
            wire["content"][0]["resource"]["text"],
            "repository read result"
        );
        assert_eq!(
            wire["content"][1]["resource"]["blob"],
            general_purpose::STANDARD.encode(b"binary payload")
        );
    }

    #[test]
    fn embedded_resource_blob_rejects_invalid_base64() {
        let result = McpGatewayToolResult {
            content: vec![McpGatewayContent::EmbeddedResource {
                resource: McpGatewayResourceContents::Blob(McpGatewayBlobResourceContents {
                    uri: "file:///tmp/data.bin".to_string(),
                    mime_type: Some("application/octet-stream".to_string()),
                    blob: "not-base64!".to_string(),
                    meta: None,
                }),
                annotations: None,
                meta: None,
            }],
            structured_content: None,
            is_error: false,
        };
        assert!(validate_tool_result(&result).is_err());
    }

    #[test]
    fn provider_diagnostic_phase_generation_and_status_invariants() {
        use McpGatewayProviderPhase as Phase;
        use McpGatewayProviderState as State;
        let phases = [
            (Phase::Configured, [false, false, false, false]),
            (Phase::Spawning, [false, false, false, false]),
            (Phase::Spawned, [true, false, false, false]),
            (Phase::Initializing, [true, true, false, false]),
            (Phase::Initialized, [true, true, true, false]),
            (Phase::Listing, [true, true, true, false]),
            (Phase::Ready, [true, true, true, true]),
            (Phase::Calling, [true, true, true, true]),
            (Phase::Failed, [true, false, false, false]),
            (Phase::Retired, [false, false, false, false]),
        ];
        for (phase, facts) in phases {
            for bits in 0..16 {
                let actual = [bits & 8 != 0, bits & 4 != 0, bits & 2 != 0, bits & 1 != 0];
                let d = McpGatewayProviderDiagnostics {
                    phase,
                    process_alive: actual[0],
                    transport_connected: actual[1],
                    protocol_initialized: actual[2],
                    tools_discovered: actual[3],
                    connection_generation: Some(if phase == Phase::Configured { 0 } else { 1 }),
                    negotiated_protocol_version: (actual[2] || phase == Phase::Failed)
                        .then(|| "2025-11-25".into()),
                    failure_stage: (phase == Phase::Failed).then(|| "idle".into()),
                    error_code: (phase == Phase::Failed).then(|| "provider_eof".into()),
                    ..Default::default()
                };
                let valid = actual == facts
                    || (matches!(phase, Phase::Failed | Phase::Retired)
                        && !actual[1]
                        && !actual[2]
                        && !actual[3]);
                assert_eq!(
                    validate_provider_diagnostics(&d).is_ok(),
                    valid,
                    "{phase:?}: {actual:?}"
                );
                if valid {
                    for state in [
                        State::NeverStarted,
                        State::Healthy,
                        State::Busy,
                        State::ConnectionRetired,
                    ] {
                        let expected = state == State::Busy
                            || (state == State::NeverStarted && phase == Phase::Configured)
                            || (state == State::Healthy
                                && matches!(phase, Phase::Initialized | Phase::Ready))
                            || (state == State::ConnectionRetired
                                && matches!(phase, Phase::Failed | Phase::Retired));
                        let response = McpGatewayResponse::success(
                            McpGatewayResponsePayload::ProviderStatus {
                                state,
                                diagnostics: Some(d.clone()),
                            },
                        );
                        assert_eq!(
                            validate_response(&response).is_ok(),
                            expected,
                            "{phase:?}: {state:?}"
                        );
                    }
                }
            }
        }
        let mut d = McpGatewayProviderDiagnostics {
            connection_generation: Some(2),
            phase: Phase::Ready,
            process_alive: true,
            transport_connected: true,
            protocol_initialized: true,
            tools_discovered: true,
            negotiated_protocol_version: Some("2025-11-25".into()),
            last_successful_call_unix_ms: Some(123),
            last_successful_call_generation: Some(1),
            ..Default::default()
        };
        assert!(validate_provider_diagnostics(&d).is_ok());
        d.last_successful_call_generation = Some(3);
        assert!(validate_provider_diagnostics(&d).is_err());
        d.last_successful_call_generation = None;
        assert!(validate_provider_diagnostics(&d).is_err());
        d.connection_generation = None; // bounded legacy data remains decodable
        d.tools_discovered = false;
        assert!(validate_provider_diagnostics(&d).is_ok());
    }

    #[test]
    fn r4_zero_generation_failure_fact_matrix() {
        use McpGatewayProviderPhase as Phase;
        use McpGatewayProviderState as State;
        for (phase, state) in [
            (Phase::Configured, State::NeverStarted),
            (Phase::Retired, State::ConnectionRetired),
        ] {
            for stage in [
                None,
                Some("spawn"),
                Some("initialize"),
                Some("tools_list"),
                Some("tools_call"),
                Some("idle"),
            ] {
                for code in [
                    None,
                    Some("provider_unavailable"),
                    Some("provider_timeout"),
                    Some("provider_eof"),
                ] {
                    let d = McpGatewayProviderDiagnostics {
                        phase,
                        connection_generation: Some(0),
                        failure_stage: stage.map(str::to_owned),
                        error_code: code.map(str::to_owned),
                        ..Default::default()
                    };
                    let expected = (stage.is_none() && code.is_none())
                        || (phase == Phase::Retired
                            && stage == Some("idle")
                            && code == Some("provider_unavailable"));
                    assert_eq!(
                        validate_response(&McpGatewayResponse::success(
                            McpGatewayResponsePayload::ProviderStatus {
                                state,
                                diagnostics: Some(d)
                            },
                        ))
                        .is_ok(),
                        expected,
                        "{phase:?} {stage:?} {code:?}"
                    );
                }
            }
        }
        // No new restrictions on bounded legacy snapshots without a generation.
        let legacy = McpGatewayProviderDiagnostics {
            phase: Phase::Retired,
            failure_stage: Some("tools_call".into()),
            error_code: Some("provider_timeout".into()),
            ..Default::default()
        };
        assert!(validate_provider_diagnostics(&legacy).is_ok());
    }

    #[test]
    fn r6_generation_bearing_joint_fact_matrix() {
        use McpGatewayProviderPhase as Phase;
        use McpGatewayProviderState as State;
        // Independent table oracle: columns are phase masks for
        // (no version, no current success), (version, no current success),
        // (version, current success). No version + current success is
        // never reachable. Each row lists the observed failure class.
        const CONFIG: u16 = 1 << 0;
        const SPAWNING: u16 = 1 << 1;
        const SPAWNED: u16 = 1 << 2;
        const INITIALIZING: u16 = 1 << 3;
        const INITIALIZED: u16 = 1 << 4;
        const LISTING: u16 = 1 << 5;
        const READY: u16 = 1 << 6;
        const CALLING: u16 = 1 << 7;
        const FAILED: u16 = 1 << 8;
        const RETIRED: u16 = 1 << 9;
        const START: u16 = SPAWNING | SPAWNED | INITIALIZING;
        const ACTIVE: u16 = INITIALIZED | LISTING | READY | CALLING;
        const TERMINAL: u16 = FAILED | RETIRED;
        const LIST_HISTORY: u16 = INITIALIZED | LISTING | RETIRED;
        const CALL_HISTORY: u16 = LISTING | READY | RETIRED;
        let phases = [
            (Phase::Configured, CONFIG, [false; 4]),
            (Phase::Spawning, SPAWNING, [false; 4]),
            (Phase::Spawned, SPAWNED, [true, false, false, false]),
            (
                Phase::Initializing,
                INITIALIZING,
                [true, true, false, false],
            ),
            (Phase::Initialized, INITIALIZED, [true, true, true, false]),
            (Phase::Listing, LISTING, [true, true, true, false]),
            (Phase::Ready, READY, [true; 4]),
            (Phase::Calling, CALLING, [true; 4]),
            (Phase::Failed, FAILED, [true, false, false, false]),
            (Phase::Failed, FAILED, [false; 4]),
            (Phase::Retired, RETIRED, [true, false, false, false]),
            (Phase::Retired, RETIRED, [false; 4]),
        ];
        let mut rows = vec![
            (
                None,
                None,
                [START | RETIRED, ACTIVE | RETIRED, ACTIVE | RETIRED],
                false,
            ),
            (
                Some("idle"),
                Some("provider_unavailable"),
                [TERMINAL; 3],
                false,
            ),
        ];
        // Pre-child errors cannot have a process, even after retirement.
        for code in [
            "provider_env_forbidden",
            "provider_env_missing",
            "provider_cwd_invalid",
            "provider_cwd_unavailable",
            "provider_spawn_failed",
        ] {
            rows.push((Some("spawn"), Some(code), [TERMINAL, 0, 0], true));
        }
        for code in [
            "provider_stdio_unavailable",
            "provider_reader_unavailable",
            "provider_writer_unavailable",
            "provider_runtime_unavailable",
        ] {
            rows.push((Some("spawn"), Some(code), [TERMINAL, 0, 0], false));
        }
        for code in [
            "provider_eof",
            "provider_malformed_json",
            "provider_message_too_large",
            "provider_stdout_failed",
            "provider_stdin_failed",
            "provider_notification_flood",
            "provider_protocol_version_unsupported",
        ] {
            rows.push((Some("spawn"), Some(code), [TERMINAL, 0, 0], false));
            rows.push((
                Some("initialize"),
                Some(code),
                [TERMINAL, TERMINAL, 0],
                false,
            ));
            for stage in ["tools_list", "tools_call", "idle"] {
                rows.push((Some(stage), Some(code), [0, TERMINAL, TERMINAL], false));
            }
        }
        for code in ["provider_initialize_invalid", "provider_timeout"] {
            rows.push((Some("initialize"), Some(code), [TERMINAL, 0, 0], false));
        }
        for code in [
            "provider_timeout",
            "provider_cancelled",
            "provider_protocol_error",
        ] {
            for stage in ["tools_list", "tools_call"] {
                rows.push((Some(stage), Some(code), [0, TERMINAL, TERMINAL], false));
            }
        }
        rows.push((
            Some("idle"),
            Some("provider_timeout"),
            [0, TERMINAL, TERMINAL],
            false,
        ));
        for code in [
            "invalid_provider_tools",
            "provider_rpc_error",
            "provider_pagination_limit",
        ] {
            rows.push((
                Some("tools_list"),
                Some(code),
                [0, LIST_HISTORY, LIST_HISTORY],
                false,
            ));
        }
        for code in [
            "invalid_provider_result",
            "unsupported_provider_content",
            "provider_business_error",
            "provider_rpc_error",
            "provider_pagination_limit",
        ] {
            rows.push((
                Some("tools_call"),
                Some(code),
                [0, CALL_HISTORY, CALL_HISTORY],
                false,
            ));
        }
        let mut codes = vec![None, Some("unknown_reason")];
        for (_, code, _, _) in &rows {
            if !codes.contains(code) {
                codes.push(*code);
            }
        }
        let mut observations = 0;
        let mut accepts = 0;
        for (phase, phase_bit, facts) in phases {
            for generation in [0, 1, 2] {
                for version in [None, Some("2025-11-25")] {
                    for (success_time, success_generation) in [
                        (None, None),
                        (Some(123), Some(1)),
                        (Some(123), Some(2)),
                        (Some(123), Some(3)),
                        (Some(123), Some(0)),
                        (Some(123), None),
                        (None, Some(1)),
                    ] {
                        for stage in [
                            None,
                            Some("spawn"),
                            Some("initialize"),
                            Some("tools_list"),
                            Some("tools_call"),
                            Some("idle"),
                            Some("unknown_stage"),
                        ] {
                            for code in codes.iter().copied() {
                                let valid_history = match (success_time, success_generation) {
                                    (None, None) => true,
                                    (Some(_), Some(sg)) => (1..=generation).contains(&sg),
                                    _ => false,
                                };
                                let current = success_generation == Some(generation);
                                let expected = valid_history
                                    && if generation == 0 {
                                        !facts[0]
                                            && version.is_none()
                                            && ((phase == Phase::Configured
                                                && stage.is_none()
                                                && code.is_none())
                                                || (phase == Phase::Retired
                                                    && ((stage.is_none() && code.is_none())
                                                        || (stage == Some("idle")
                                                            && code
                                                                == Some("provider_unavailable")))))
                                    } else if version.is_none() && current {
                                        false
                                    } else {
                                        let column = if version.is_none() {
                                            0
                                        } else if current {
                                            2
                                        } else {
                                            1
                                        };
                                        rows.iter().any(
                                            |(allowed_stage, allowed_code, masks, pre_child)| {
                                                *allowed_stage == stage
                                                    && *allowed_code == code
                                                    && masks[column] & phase_bit != 0
                                                    && (!pre_child || !facts[0])
                                            },
                                        )
                                    };
                                let diag = McpGatewayProviderDiagnostics {
                                    phase,
                                    process_alive: facts[0],
                                    transport_connected: facts[1],
                                    protocol_initialized: facts[2],
                                    tools_discovered: facts[3],
                                    connection_generation: Some(generation),
                                    last_successful_call_unix_ms: success_time,
                                    last_successful_call_generation: success_generation,
                                    negotiated_protocol_version: version.map(str::to_owned),
                                    failure_stage: stage.map(str::to_owned),
                                    error_code: code.map(str::to_owned),
                                    ..Default::default()
                                };
                                let response = McpGatewayResponse::success(
                                    McpGatewayResponsePayload::ProviderStatus {
                                        state: State::Busy,
                                        diagnostics: Some(diag),
                                    },
                                );
                                assert_eq!(
                                    validate_response(&response).is_ok(), expected,
                                    "{phase:?} {facts:?} g={generation} sg={success_generation:?} time={success_time:?} version={version:?} stage={stage:?} code={code:?}"
                                );
                                observations += 1;
                                accepts += usize::from(expected);
                            }
                        }
                    }
                }
            }
        }
        eprintln!("R6 joint matrix: {observations} observations; {accepts} accepts");
        assert!(observations > 50_000 && accepts > 0);
    }

    #[test]
    fn provider_diagnostics_discard_bounded_legacy_stderr() {
        let diagnostics = McpGatewayProviderDiagnostics {
            phase: McpGatewayProviderPhase::Ready,
            transport: None,
            process_alive: true,
            transport_connected: true,
            protocol_initialized: true,
            tools_discovered: true,
            negotiated_protocol_version: Some("2025-11-25".to_string()),
            last_successful_call_unix_ms: Some(1_796_700_000_000),
            connection_generation: Some(1),
            last_successful_call_generation: Some(1),
            failure_stage: None,
            error_code: None,
            stderr_tail: Some("provider started\nready".to_string()),
        };
        validate_provider_diagnostics(&diagnostics).unwrap();
        let mut legacy = serde_json::to_value(&diagnostics).unwrap();
        assert!(legacy.get("stderr_tail").is_none());
        legacy["stderr_tail"] = serde_json::json!("synthetic unknown-format canary");
        let decoded: McpGatewayProviderDiagnostics =
            serde_json::from_value(legacy.clone()).unwrap();
        assert!(decoded.stderr_tail.is_none());
        assert!(!format!("{decoded:?}").contains("canary"));
        assert!(!serde_json::to_string(&decoded).unwrap().contains("canary"));
        legacy["stderr_tail"] =
            serde_json::json!("x".repeat(MCP_GATEWAY_MAX_PROVIDER_STDERR_BYTES + 1));
        assert!(serde_json::from_value::<McpGatewayProviderDiagnostics>(legacy).is_err());
    }

    #[test]
    fn tools_call_wire_has_no_caller_meta_but_tool_descriptor_meta_is_preserved() {
        let request = McpGatewayRequest::ToolsCall {
            provider_id: "provider".to_string(),
            provider_instance_id: "instance".to_string(),
            name: "echo".to_string(),
            arguments: json!({"value": "hello"}),
            expected_schema: McpGatewaySchemaObservation {
                input_schema: json!({"type": "object"}),
                output_schema: None,
                annotations: None,
            },
            allow_resource_links: false,
            allow_embedded_resources: false,
        };
        let encoded = serde_json::to_value(&request).unwrap();
        assert!(encoded.get("allow_resource_links").is_none());
        assert!(encoded.get("_meta").is_none());
        let mut injected = encoded;
        injected["_meta"] = json!({"progressToken": "outer"});
        assert!(serde_json::from_value::<McpGatewayRequest>(injected).is_err());

        let tool = McpGatewayTool {
            name: "echo".to_string(),
            title: None,
            description: None,
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: None,
            meta: Some(json!({"providerExtension": true})),
        };
        validate_tools(std::slice::from_ref(&tool)).unwrap();
        assert_eq!(
            serde_json::to_value(tool).unwrap()["_meta"]["providerExtension"],
            true
        );
    }

    #[test]
    fn rejects_duplicate_tools_and_unsupported_content() {
        let tool = McpGatewayTool {
            name: "echo".to_string(),
            title: None,
            description: None,
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: None,
            meta: None,
        };
        assert!(validate_tools(&[tool.clone(), tool]).is_err());

        let raw = json!({
            "content": [{"type": "audio", "data": "AA==", "mimeType": "audio/wav"}],
            "isError": false
        });
        assert!(serde_json::from_value::<McpGatewayToolResult>(raw).is_err());
    }

    #[test]
    fn composite_tool_description_above_four_kib_remains_listed() {
        let tool = |name: &str, bytes: usize| McpGatewayTool {
            name: name.to_string(),
            title: None,
            description: Some("x".repeat(bytes)),
            input_schema: json!({"type": "object"}),
            output_schema: None,
            annotations: None,
            meta: None,
        };
        validate_tools(&[tool("timeline", 20_000), tool("echo", 32)])
            .expect("a 20000-byte composite description stays inside the gateway bound");
        validate_tools_with_description_limit(&[tool("timeline", 96 * 1024)], 128 * 1024)
            .expect("an explicit higher operator limit remains within the wire hard cap");
        assert!(validate_tools_with_description_limit(
            &[tool("timeline", 96 * 1024)],
            MCP_GATEWAY_DEFAULT_DESCRIPTION_BYTES
        )
        .unwrap_err()
        .contains("65536"));
        let error = validate_tools(&[tool("timeline", MCP_GATEWAY_MAX_DESCRIPTION_BYTES + 1)])
            .expect_err("one byte past the description bound is rejected");
        assert!(error.contains("timeline"), "{error}");
        assert!(
            error.contains(&MCP_GATEWAY_MAX_DESCRIPTION_BYTES.to_string()),
            "{error}"
        );
    }

    #[test]
    fn remote_http_spawn_timeout_diagnostics_validate_while_stdio_spawn_timeout_stays_rejected() {
        let req = McpGatewayRequest::ProviderStatus {
            provider_id: "context7".to_string(),
            provider_instance_id: "inst-1".to_string(),
            include_diagnostics: true,
            allow_remote_diagnostics: true,
        };
        let remote_timeout =
            McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
                state: McpGatewayProviderState::ConnectionRetired,
                diagnostics: Some(McpGatewayProviderDiagnostics {
                    transport: Some(McpGatewayTransportKind::StreamableHttp),
                    phase: McpGatewayProviderPhase::Failed,
                    process_alive: false,
                    transport_connected: false,
                    protocol_initialized: false,
                    tools_discovered: false,
                    connection_generation: Some(1),
                    negotiated_protocol_version: None,
                    last_successful_call_unix_ms: None,
                    last_successful_call_generation: None,
                    failure_stage: Some("spawn".to_string()),
                    error_code: Some("provider_timeout".to_string()),
                    stderr_tail: None,
                }),
            });
        validate_response_for_request(&req, &remote_timeout)
            .expect("Streamable HTTP DNS/spawn timeout diagnostics must validate");

        for stdio_transport in [None, Some(McpGatewayTransportKind::Stdio)] {
            let stdio_timeout =
                McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus {
                    state: McpGatewayProviderState::ConnectionRetired,
                    diagnostics: Some(McpGatewayProviderDiagnostics {
                        transport: stdio_transport,
                        phase: McpGatewayProviderPhase::Failed,
                        process_alive: false,
                        transport_connected: false,
                        protocol_initialized: false,
                        tools_discovered: false,
                        connection_generation: Some(1),
                        negotiated_protocol_version: None,
                        last_successful_call_unix_ms: None,
                        last_successful_call_generation: None,
                        failure_stage: Some("spawn".to_string()),
                        error_code: Some("provider_timeout".to_string()),
                        stderr_tail: None,
                    }),
                });
            assert!(
                validate_response_for_request(&req, &stdio_timeout).is_err(),
                "STDIO spawn timeout must remain rejected for transport={stdio_transport:?}"
            );
        }
    }
}
