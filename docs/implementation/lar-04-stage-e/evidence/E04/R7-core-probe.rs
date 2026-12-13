use webcodex_core::mcp_gateway::*;
use McpGatewayProviderPhase::*;
use McpGatewayProviderState::*;
fn check(label:&str, state:McpGatewayProviderState, phase:McpGatewayProviderPhase, facts:[bool;4], g:Option<u64>, sg:Option<u64>, version:Option<&str>, reason:Option<(&str,&str)>) {
    let d=McpGatewayProviderDiagnostics {
        phase, process_alive:facts[0], transport_connected:facts[1], protocol_initialized:facts[2], tools_discovered:facts[3],
        connection_generation:g, last_successful_call_generation:sg, last_successful_call_unix_ms:sg.map(|_|123),
        negotiated_protocol_version:version.map(str::to_owned),
        failure_stage:reason.map(|(stage,_)|stage.to_owned()), error_code:reason.map(|(_,code)|code.to_owned()),
        ..Default::default()
    };
    let req=McpGatewayRequest::ProviderStatus{provider_id:"fake".into(),provider_instance_id:"synthetic".into(),include_diagnostics:true};
    let response=McpGatewayResponse::success(McpGatewayResponsePayload::ProviderStatus{state,diagnostics:Some(d)});
    println!("{label}: {}",match validate_response_for_request(&req,&response){Ok(())=>"ACCEPT",Err(_)=>"REJECT"});
}
fn main(){
    let ready=[true,true,true,true]; let init=[true,true,true,false]; let down=[true,false,false,false]; let zero=[false;4];
    let v=Some("2025-11-25");
    check("ready_known_control",Healthy,Ready,ready,Some(1),Some(1),v,None);
    check("ready_unknown_version",Healthy,Ready,ready,Some(1),Some(1),Some("9999-11-11"),None);
    check("ready_nonversion_hyphens",Healthy,Ready,ready,Some(1),None,Some("---"),None);
    check("busy_unknown_version",Busy,Listing,init,Some(1),None,Some("9999-11-11"),None);
    check("ready_missing_version_control",Healthy,Ready,ready,Some(1),Some(1),None,None);
    check("legacy_unknown_version",Healthy,Ready,ready,None,None,Some("9999-11-11"),None);
    check("call_pagination_classification",Healthy,Ready,ready,Some(1),None,v,Some(("tools_call","provider_pagination_limit")));
    check("same_generation_rediscovery",Busy,Listing,init,Some(2),Some(2),v,Some(("tools_call","provider_business_error")));
    check("failed_initialize_after_valid_reply",Busy,Failed,down,Some(2),Some(1),v,Some(("initialize","provider_eof")));
    check("failed_initialize_with_current_success",Busy,Failed,down,Some(2),Some(2),v,Some(("initialize","provider_eof")));
    check("failed_call_after_valid_reply",Busy,Failed,down,Some(2),Some(2),v,Some(("tools_call","provider_eof")));
    check("retired_zero_poison",ConnectionRetired,Retired,zero,Some(0),None,None,Some(("idle","provider_unavailable")));
    check("retired_zero_remote_failure",ConnectionRetired,Retired,zero,Some(0),None,None,Some(("idle","provider_eof")));
    check("retired_known_old_success",ConnectionRetired,Retired,zero,Some(2),Some(1),v,Some(("tools_list","provider_rpc_error")));
    check("failed_env_live_child",ConnectionRetired,Failed,down,Some(2),Some(1),None,Some(("spawn","provider_env_missing")));
    check("busy_call_without_discovery",Busy,Calling,init,Some(2),Some(1),v,None);
}
