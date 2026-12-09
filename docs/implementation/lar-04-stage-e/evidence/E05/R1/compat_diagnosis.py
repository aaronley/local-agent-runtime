"""Diagnostic causal control against already built run2 exact-source adapters."""
import copy,json,pathlib,subprocess
root=pathlib.Path.cwd(); out=root/"target/e05-compat-r1-run2"; d=out/"diagnosis";d.mkdir()
def worker(version,role,args=()):
    return subprocess.Popen([str(out/version/"harness.exe"),role,*map(str,args)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding="utf-8",cwd=root)
def ask(p,action,**args):
    p.stdin.write(json.dumps(dict(action=action,**args))+"\n");p.stdin.flush()
    line=p.stdout.readline()
    if not line: raise RuntimeError("worker EOF")
    return json.loads(line)
r=worker("new","runner",[out/"new/fake.exe",d]);s=worker("old","server");n=worker("new","server")
try:
    inv=next(x for x in ask(r,"inventory") if x["provider_id"]=="normal")
    q={k:inv[k] for k in ("provider_id","provider_instance_id")}
    listed=ask(r,"handle",request=dict(q,operation="tools_list"))
    tool=listed["payload"]["tools"][0]
    call=ask(r,"handle",request=dict(q,operation="tools_call",name="echo",arguments={"value":"hello"},expected_schema={"inputSchema":tool["inputSchema"]}))
    assert call["dispatch_state"]=="completed"
    req=dict(q,operation="provider_status",include_diagnostics=True)
    raw=ask(r,"handle",request=req)
    print("ACTUAL_NEW_DIAGNOSTIC",json.dumps(raw))
    gen=["connection_generation","last_successful_call_generation"]
    assert all(k in raw["payload"]["diagnostics"] for k in gen)
    for drop in ([],[gen[0]],[gen[1]],gen):
        sample=copy.deepcopy(raw)
        for k in drop: del sample["payload"]["diagnostics"][k]
        result=ask(s,"project",request=req,response=sample)
        print("OLD_DECODE_CONTROL",json.dumps({"removed":drop,"decode_ok":result["decode_ok"],"model_error":result["model"]["isError"]}))
        assert result["decode_ok"]==(drop==gen)
        assert result["model"]["isError"]!=(drop==gen)
    current=ask(n,"project",request=req,response=raw)
    assert current["decode_ok"] and not current["model"]["isError"]
    print("NEW_DECODE_CONTROL PASS; field removal is diagnostic only, not a product fix")
finally:
    for p in (r,s,n):
        p.stdin.close(); assert p.wait(timeout=20)==0
