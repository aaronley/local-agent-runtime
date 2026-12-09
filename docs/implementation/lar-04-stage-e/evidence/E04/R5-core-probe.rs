use webcodex_core::mcp_gateway::*;
fn check(label:&str, phase:McpGatewayProviderPhase,p:bool,t:bool,i:bool,d:bool,g:u64,sg:Option<u64>,stage:Option<&str>,code:Option<&str>,version:Option<&str>) {
 let diag=McpGatewayProviderDiagnostics { phase, process_alive:p, transport_connected:t, protocol_initialized:i, tools_discovered:d, connection_generation:Some(g),last_successful_call_generation:sg,last_successful_call_unix_ms:sg.map(|_|123), failure_stage:stage.map(str::to_owned),error_code:code.map(str::to_owned),negotiated_protocol_version:version.map(str::to_owned),..Default::default() };
 let state=if phase==McpGatewayProviderPhase::Configured {McpGatewayProviderState::NeverStarted} else {McpGatewayProviderState::Busy};
 let r=validate_response(&McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus{state,diagnostics:Some(diag)}));
 println!("{label}: {}", if r.is_ok() {"ACCEPT"} else {"REJECT"});
}
fn main(){
 use McpGatewayProviderPhase::*;
 check("control_zero_call_failure",Configured,false,false,false,false,0,None,Some("tools_call"),Some("provider_timeout"),None);
 check("control_old_success",Spawning,false,false,false,false,2,Some(1),None,None,None);
 check("spawning_current_success",Spawning,false,false,false,false,1,Some(1),None,None,None);
 check("spawned_current_success",Spawned,true,false,false,false,1,Some(1),None,None,None);
 check("initializing_current_success",Initializing,true,true,false,false,1,Some(1),None,None,None);
 check("spawning_negotiated_version",Spawning,false,false,false,false,1,None,None,None,Some("2025-11-25"));
 check("spawning_call_failure",Spawning,false,false,false,false,1,None,Some("tools_call"),Some("provider_timeout"),None);
}