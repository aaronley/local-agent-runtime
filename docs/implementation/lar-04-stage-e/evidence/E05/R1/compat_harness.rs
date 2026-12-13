//! Offline versioned MCP harness adapter. Production Gateway/DTO sources are
//! included byte-for-byte; only the surrounding registration/queue envelope
//! is a synthetic fixture. No service listener, real provider or credentials.
mod config;
mod shell;
mod mcp_gateway;
mod server_projection;
use config::{McpGatewayConfig, McpGatewayProviderConfig};
use mcp_gateway::McpGatewayManager;
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
use std::path::Path;
use webcodex_core::mcp_gateway::*;

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let runner = if args[1] == "runner" {
        let fake = &args[2];
        let dir = Path::new(&args[3]);
        Some(McpGatewayManager::new(&McpGatewayConfig {
            request_timeout_secs: 5,
            max_tool_description_bytes: 64 * 1024,
            providers: ["normal", "image_result", "embedded_resource", "embedded_blob", "resource_link_result", "image_error_result", "rpc_error", "crash"]
                .iter().map(|scenario| McpGatewayProviderConfig {
                    id: (*scenario).into(), name: (*scenario).into(), executable: fake.clone(),
                    args: vec![(*scenario).into(), dir.join(format!("{scenario}.log")).to_string_lossy().into_owned()],
                    cwd: None, env_from_env: Default::default(), timeout_secs: None,
                }).collect(),
        }))
    } else { None };
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let input: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let reply = match input["action"].as_str().unwrap() {
            "inventory" => json!(runner.as_ref().unwrap().provider_inventory()),
            "handle" => {
                let request: McpGatewayRequest = serde_json::from_value(input["request"].clone()).unwrap();
                json!(runner.as_ref().unwrap().handle(request))
            }
            "prepare" => {
                let request: McpGatewayRequest = serde_json::from_value(input["request"].clone()).unwrap();
                validate_request(&request).unwrap();
                json!(request)
            }
            "project" => server_projection::project(&input),
            _ => panic!("unknown harness action"),
        };
        writeln!(out, "{reply}").unwrap();
        out.flush().unwrap();
    }
    if let Some(runner) = runner { runner.shutdown(); }
}
