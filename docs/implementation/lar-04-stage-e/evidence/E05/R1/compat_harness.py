"""Compile exact old/new bridge modules and run four offline compatibility pairings.
This is a protocol-boundary harness, not full Server/Runner HTTP or OAuth E2E.
Uses the pre-existing locked Cargo artifacts; never downloads/builds dependencies.
"""
import hashlib, json, os, pathlib, re, subprocess, sys
from collections import Counter

ROOT = pathlib.Path.cwd()
E = ROOT / "docs/implementation/lar-04-stage-e/evidence/E05/R1"
OUT = ROOT / "target/e05-compat-r1-run2"
OLD = "b97d89cbb04995e39e18579d4f5aca1f27e8000e"
NEW = "fc6d1b58966217b8bbab3f1bf059bc48aa4f14e0"
RUNNER = "crates/webcodex-runner/src/webcodex_runner/"
CORE = "crates/webcodex-core/src/"
REG = "crates/webcodex-runner-registry/src/polling.rs"
SERVER = "src/mcp_gateway.rs"
OUT.mkdir(parents=True, exist_ok=False)
os.environ["CARGO_PKG_VERSION"] = "0.5.1"
os.environ["CARGO_NET_OFFLINE"] = "true"
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def git(*args): return subprocess.check_output(["git", *args], cwd=ROOT)
assert git("rev-parse", "HEAD").decode().strip() == NEW
assert git("rev-parse", OLD).decode().strip() == OLD
assert not git("diff", "--name-only", OLD, "--", "Cargo.lock", "crates/webcodex-process", "crates/webcodex-runner/Cargo.toml").strip(), "dependency/process source drift"
def write(p, s): p.write_bytes(s.encode("utf-8") if isinstance(s,str) else s)
def between(s, start, end):
    assert s.count(start) == 1, start
    i=s.index(start); j=s.index(end,i+len(start)); return s[i:j]
def source(v, path, dest):
    data = git("show", f"{OLD}:{path}") if v == "old" else (ROOT/path).read_bytes()
    write(dest,data)
    print("SOURCE",v,path,sha(dest),flush=True)
    return data.decode("utf-8").replace("\r\n","\n")
# Exact rlibs from the recorded Cargo compiler artifacts (not newest-by-mtime).
deps={}
native=set()
for line in (ROOT/"target/e05-compile.jsonl").read_text(encoding="utf-8-sig").splitlines():
    if not line.startswith("{"): continue
    a=json.loads(line)
    if a["reason"]=="compiler-artifact":
        for f in a["filenames"]:
            if f.endswith(".rlib"):
                name=a["target"]["name"]
                if name in ("base64","serde","serde_json","rmcp","tokio","uuid","tracing","webcodex_process"):
                    assert name not in deps or deps[name]==f, (name,deps.get(name),f)
                    deps[name]=f
    if a["reason"]=="build-script-executed":
        native.update(a.get("linked_paths",[]))
assert len(deps)==8,deps
for n,p in sorted(deps.items()): print("DEPENDENCY",n,sha(pathlib.Path(p)),flush=True)
depdir=str(ROOT/"target/e05-tests/debug/deps")
def rustc(src, output, names=(), extra=()):
    cmd=["rustc","--edition=2024","-Awarnings","-L",f"dependency={depdir}"]
    for p in sorted(native): cmd += ["-L",p]
    for n in names: cmd += ["--extern",f"{n}={deps[n]}"]
    cmd += list(extra)+[str(src),"-o",str(output)]
    print("BUILD",str(src),flush=True)
    subprocess.run(cmd,check=True,cwd=ROOT)
    print("ARTIFACT",output.name,sha(output),flush=True)
def build(v):
    d=OUT/v; d.mkdir()
    core=source(v,CORE+"mcp_gateway.rs",d/"core_gateway.rs")
    art=source(v,CORE+"artifact_policy.rs",d/"artifact_policy.source")
    const=re.search(r"^pub const MAX_MCP_IMAGE_BYTES:.*?;",art,re.M).group()
    write(d/"core.rs",f'pub mod artifact_policy {{ {const} }}\n#[path="core_gateway.rs"] pub mod mcp_gateway;\n')
    corelib=d/"libwebcodex_core.rlib"
    rustc(d/"core.rs",corelib,["base64","serde","serde_json"],["--crate-name","webcodex_core","--crate-type","rlib","-C",f"metadata=e05_{v}"])
    source(v,RUNNER+"mcp_gateway.rs",d/"mcp_gateway.rs")
    cfg=source(v,RUNNER+"config.rs",d/"config.source")
    write(d/"config.rs",'use serde::Deserialize;\nuse std::collections::BTreeMap;\nuse webcodex_core::mcp_gateway::MCP_GATEWAY_DEFAULT_DESCRIPTION_BYTES;\n'+between(cfg,"pub(crate) const MCP_GATEWAY_MAX_CWD_BYTES","pub(crate) const PLUGIN_MAX_COMMAND_BYTES"))
    shell=source(v,RUNNER+"shell/environment.rs",d/"environment.source")
    write(d/"shell.rs",between(shell,"pub(super) const SENSITIVE_ENV_KEYS","pub(super) fn should_inherit_env_key"))
    src=source(v,SERVER,d/"server.source")
    polling=source(v,REG,d/"polling.source")
    rp=source(v,CORE+"runner_protocol.rs",d/"runner_protocol.source")
    for cap in ("McpGatewayResourceLinks","McpGatewayEmbeddedResources","McpGatewayProviderDiagnostics"):
        assert cap in rp and "supports(RunnerCapabilityId::"+cap+")" in src,cap
    # Exact versioned Server projection and Registry bridge acceptance expressions.
    decl=between(src,"#[derive(Debug)]\nstruct GatewayError","#[derive(Debug, Deserialize)]\n#[serde(deny_unknown_fields)]\nstruct McpToolArguments")
    projection=between(src,"fn response_provider_status(","#[cfg(test)]")
    status=between(src,"    let (state, diagnostics) = response_provider_status(response)?;","\n}\n")
    model=between(src,"fn model_provider_diagnostics(","async fn describe(") if v=="new" else ""
    tail=between(src,"    let dispatch_state = response.dispatch_state;","\n}\n\nasync fn visible_provider_candidates(")
    start="            let response = match mcp_gateway {" if v=="old" else "            let mut response = match mcp_gateway {"
    acceptance=between(polling,start,"\n            if pending.dispatched {")
    # The surrounding registry outer fields are controlled synthetic facts. Actual
    # outer transport active-instance checks are tested in the product registry suite.
    wrapper=r'''
use webcodex_core::mcp_gateway::*;
use serde_json::{json,Value};
struct Provider { provider_id: String, name: String }
fn status_projection(response: McpGatewayResponse, provider: Provider) -> Result<Value, GatewayError> {
__STATUS__
}
fn call_projection(response: McpGatewayResponse) -> Result<McpGatewayToolResult,GatewayError> {
__CALL__
}
struct Fence { runner_instance_id: String, provider_id: String, provider_instance_id: String }
enum PendingDispatchFence { McpGateway(Fence) }
struct Pending { dispatched: bool, dispatch_fence: PendingDispatchFence }
struct Body { runner_instance_id: String, exit_code: Option<()>, stdout: Option<()>, stderr: Option<()>, duration_ms: Option<()>, error: Option<()>, stdout_truncated: bool, stderr_truncated: bool }
pub fn project(input: &Value) -> Value {
    let req: McpGatewayRequest = serde_json::from_value(input["request"].clone()).unwrap();
    let request = &req;
    let pending = Pending { dispatched: input["dispatched"].as_bool().unwrap_or(true), dispatch_fence: PendingDispatchFence::McpGateway(Fence { runner_instance_id: "fixture-runner-instance".into(), provider_id: request.provider_id().into(), provider_instance_id: request.provider_instance_id().into() }) };
    let body = Body { runner_instance_id:"fixture-runner-instance".into(), exit_code:None,stdout:None,stderr:None,duration_ms:None,error:None,stdout_truncated:false,stderr_truncated:false };
    let command_execution_state:Option<()> = None; let plugin_gateway:Option<()> = None; let coding_agent:Option<()> = None;
    let decoded = serde_json::from_value::<McpGatewayResponse>(input["response"].clone());
    let decode_ok = decoded.is_ok();
    let mcp_gateway = decoded.ok();
__ACCEPT__
    let wire_state=response.dispatch_state;
    let response=__SANITIZE__;
    let model = match request {
        McpGatewayRequest::ProviderStatus { .. } => render_gateway_result(status_projection(response, Provider{provider_id:request.provider_id().into(),name:request.provider_id().into()}).map(GatewaySuccess::Metadata)),
        McpGatewayRequest::ToolsList { .. } => render_gateway_result(response_tools(response).map(|tools|GatewaySuccess::Metadata(json!(tools)))),
        McpGatewayRequest::ToolsCall { .. } => render_gateway_result(call_projection(response).map(GatewaySuccess::UpstreamToolResult)),
    };
    json!({"decode_ok":decode_ok,"wire_state":wire_state,"model":model})
}
'''
    wrapper=wrapper.replace("__STATUS__",status).replace("__CALL__",tail).replace("__ACCEPT__",acceptance).replace("__SANITIZE__","sanitize_bridge_error(response)" if v=="new" else "response")
    alias="validate_response_for_request" if v=="new" else "validate_response"
    write(d/"server_projection.rs",f"use webcodex_core::mcp_gateway::{alias} as validate_mcp_gateway_response;\n"+decl+model+projection+wrapper)
    write(d/"harness.rs",(E/"compat_harness.rs").read_bytes())
    exe=d/"harness.exe"
    rustc(d/"harness.rs",exe,["serde","serde_json","rmcp","tokio","uuid","tracing","webcodex_process"],["--extern",f"webcodex_core={corelib}"])
    source(v,RUNNER+"fake_mcp_gateway.rs",d/"fake.rs")
    fake=d/"fake.exe"; rustc(d/"fake.rs",fake)
    return exe,fake
# Python multiline Rust template intentionally embedded above; exact fragments
# remain independently hashed via the original source and generated artifact.
class Worker:
    def __init__(self, exe, role, directory, fake=None):
        directory.mkdir()
        self.err=(directory/"stderr.log").open("wb")
        args=[str(exe),role]+([str(fake),str(directory)] if fake else [])
        self.p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.err,text=True,encoding="utf-8",cwd=ROOT)
    def ask(self, action, **data):
        self.p.stdin.write(json.dumps(dict(action=action,**data))+"\n"); self.p.stdin.flush()
        line=self.p.stdout.readline()
        if not line: raise RuntimeError(f"worker EOF: {self.p.poll()}")
        return json.loads(line)
    def close(self):
        self.p.stdin.close(); rc=self.p.wait(timeout=20); self.err.close()
        if rc: raise RuntimeError(f"worker exit {rc}")
counts={}
def run_pair(sv,rv,bins):
    pair=f"{sv}/{rv}"; print("PAIR",pair,flush=True)
    d=OUT/f"pair-{sv}-{rv}"; d.mkdir()
    server=Worker(bins[sv][0],"server",d/"server")
    runner=Worker(bins[rv][0],"runner",d/"runner",bins[rv][1])
    count=Counter()
    def record(name, ok, **facts):
        count["PASS" if ok else "FAIL"]+=1
        print(json.dumps(dict(pair=pair,case=name,status="PASS" if ok else "FAIL",**facts),ensure_ascii=True),flush=True)
    def transact(req):
        sent=server.ask("prepare",request=req)
        raw=runner.ask("handle",request=sent)
        final=server.ask("project",request=sent,response=raw)
        return sent,raw,final
    def base(op,provider):
        return {"operation":op,"provider_id":provider["provider_id"],"provider_instance_id":provider["provider_instance_id"]}
    try:
        inventory={p["provider_id"]:p for p in runner.ask("inventory")}
        record("inventory_exact",len(inventory)==8 and len({p["provider_instance_id"] for p in inventory.values()})==8)
        schemas={}
        for scenario,p in inventory.items():
            sent,raw,fin=transact(base("tools_list",p))
            tools=(raw.get("payload") or {}).get("tools",[])
            ok=fin["decode_ok"] and not fin["model"]["isError"] and len(tools)==1 and tools[0]["name"]=="echo" and fin["model"]["structuredContent"]==tools
            record("list_"+scenario,ok)
            assert tools
            t=tools[0]; schemas[scenario]={"inputSchema":t["inputSchema"]}
            for k in ("outputSchema","annotations"):
                if k in t: schemas[scenario][k]=t[k]
        def call(scenario,link=False,embedded=False):
            p=inventory[scenario]; req=base("tools_call",p)
            req.update(name="echo",arguments={"value":"hello"},expected_schema=schemas[scenario],allow_resource_links=link,allow_embedded_resources=embedded)
            return transact(req)
        # All eight independent advertised capability combinations. No
        # capability bit may silently enable one of the others.
        for mask in range(8):
            link=bool(mask&1); embedded=bool(mask&2); diag=bool(mask&4)
            for scenario,allowed in [("resource_link_result",link),("embedded_resource",embedded),("embedded_blob",embedded)]:
                sent,raw,fin=call(scenario,link,embedded)
                flags=sent.get("allow_resource_links",False)==link and sent.get("allow_embedded_resources",False)==embedded
                m=fin["model"]; result=(raw.get("payload") or {}).get("result")
                if allowed:
                    content=(result or {}).get("content",[{}])[0]
                    if scenario=="resource_link_result": oracle=content.get("type")=="resource_link" and content.get("uri")=="file:///tmp/x" and content.get("name")=="x"
                    elif scenario=="embedded_resource": oracle=content.get("type")=="resource" and content.get("resource",{}).get("text")=="embedded repository file contents"
                    else: oracle=content.get("type")=="resource" and content.get("resource",{}).get("blob")=="YmluYXJ5IHBheWxvYWQ="
                    ok=flags and fin["decode_ok"] and fin["wire_state"]=="completed" and not m["isError"] and result==m and oracle
                else:
                    # A completed exchange without trustworthy effect result
                    # cannot be represented as confirmed non-execution.
                    ok=flags and fin["decode_ok"] and m["isError"] and fin["wire_state"]=="outcome_unknown" and m["structuredContent"].get("dispatchState")=="outcome_unknown"
                record(f"mask{mask}_{scenario}",ok,enabled=allowed,state=fin["wire_state"],decode=fin["decode_ok"],error=m.get("structuredContent",{}).get("error",{}).get("code") if m.get("isError") and isinstance(m.get("structuredContent"),dict) else None)
            req=base("provider_status",inventory["normal"]); req["include_diagnostics"]=diag
            sent,raw,fin=transact(req); m=fin["model"]; payload=raw.get("payload") or {}
            out=m.get("structuredContent",{})
            ok=sent.get("include_diagnostics",False)==diag and fin["decode_ok"] and not m["isError"] and ("diagnostics" in payload)==diag and ("diagnostics" in out)==diag
            if diag and ok:
                got=out["diagnostics"]; actual=payload["diagnostics"]
                ok=all(got.get(k)==actual.get(k) for k in ["phase","process_alive","transport_connected","protocol_initialized","tools_discovered","negotiated_protocol_version"])
                if rv=="new": ok=ok and got.get("connection_generation")==actual.get("connection_generation") and "connection_generation" in got
            record(f"mask{mask}_status",ok,enabled=diag,state=fin["wire_state"],decode=fin["decode_ok"])
        for scenario in ("normal","image_result","image_error_result"):
            sent,raw,fin=call(scenario,True,True)
            result=(raw.get("payload") or {}).get("result"); m=fin["model"]
            ok=fin["decode_ok"] and fin["wire_state"]=="completed" and m==result
            if scenario=="normal": ok=ok and m.get("structuredContent")=={"call":1} and m["content"]==[{"type":"text","text":"call-1"}] and not m["isError"]
            if scenario=="image_result": ok=ok and m["content"][0].get("data")=="iVBORw0KGgo=" and not m["isError"]
            if scenario=="image_error_result": ok=ok and m["isError"] and m.get("structuredContent")=={"code":"IMAGE_ERROR"} and m["content"][0].get("data")=="/9j/"
            record("result_"+scenario,ok)
        # Legacy/current actual error exchange and transport failure.
        for scenario in ("rpc_error","crash"):
            sent,raw,fin=call(scenario,True,True)
            m=fin["model"]; record("effect_"+scenario,fin["decode_ok"] and m["isError"] and fin["wire_state"]=="outcome_unknown" and m["structuredContent"].get("dispatchState")=="outcome_unknown",state=fin["wire_state"])
            marker=d/"runner"/f"{scenario}.log"; record("once_"+scenario,marker.read_text().splitlines().count("call")==1)
        p=inventory["normal"]; req=base("tools_call",p)
        req.update(name="echo",arguments={"value":"hello"},expected_schema=schemas["normal"])
        # Source-level result-boundary negative control: inject a real typed
        # wrong response variant, not a real side effect.
        wire=server.ask("prepare",request=req)
        wrong={"dispatch_state":"completed","payload":{"kind":"tools","tools":[]}}
        fin=server.ask("project",request=wire,response=wrong)
        record("dispatched_wrong_variant",fin["model"]["isError"] and fin["model"]["structuredContent"].get("dispatchState")=="outcome_unknown",state=fin["model"]["structuredContent"].get("dispatchState"))
        marker=d/"runner"/"normal.log"; before=marker.read_bytes()
        req["provider_instance_id"]="stale-fixture-instance"
        sent,raw,fin=transact(req)
        record("stale_provider_no_dispatch",fin["model"]["isError"] and fin["wire_state"]=="not_started" and marker.read_bytes()==before,state=fin["wire_state"])
    finally:
        runner.close(); server.close()
    counts[pair]=dict(count)
    print("PAIR_SUMMARY",pair,dict(count),flush=True)
bins={v:build(v) for v in ("old","new")}
for sv,rv in (("old","old"),("old","new"),("new","old"),("new","new")): run_pair(sv,rv,bins)
print("MATRIX_SUMMARY",json.dumps(counts,sort_keys=True),flush=True)
sys.exit(1 if any(c.get("FAIL",0) for c in counts.values()) else 0)
