"""Synthetic exact hardened runtime (Stalwart Community 1.3.2) read-only gates.
No live endpoint, customer data or secrets. All admin setup disposable.
"""
import base64
import json
import os
import secrets
import uuid
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"production"))
import native_schema2_fixture as f
from stalwart_readonly_adapter import CountAdapter,StalwartCountProvider,AdapterGate,transport,PERMISSIONS,CORE,MAIL,MGMT
from hmail_telemetry_mock import Binding,ReadOnlyCollectors,TelemetryStore

def basic(u,p):return "Basic "+base64.b64encode((u+":"+p).encode()).decode()
def rows(kind):
    fields={"Account":"id,name,domainId,emailAddress","Domain":"id,name","Role":"id,description"}
    return [json.loads(x) for x in f.cli("query",kind,"--fields",fields[kind],"--json",capture_output=True,text=True).stdout.splitlines() if x.strip()]
def one(seq,predicate):
    vals=[x for x in seq if predicate(x)]
    assert len(vals)==1,"fixture_lookup"
    return vals[0]
def errored(method,payload):
    # Server may return whole method error or per-object forbidden.
    if method=="error":
        return payload.get("type") in ("forbidden","accountNotFound","accountNotSupportedByMethod","notAuthenticated","unknownMethod")
    for k in ("notCreated","notUpdated","notDestroyed"):
        for p in payload.get(k,{}).values():
            if p.get("type") in ("forbidden","accountNotFound","notAuthenticated"):return True
    return False
def deny(req,method,args,using=(CORE,MGMT)):
    try:m,p=req(method,args,using)
    except AdapterGate as e:
        assert str(e)=="jmap_http_denied","transport failure is not permission proof"
    else:assert errored(m,p),"unexpected method acceptance"
    print("DENIED:",method,flush=True)

def main():
    f.assert_runner();f.ROOT.mkdir(mode=0o700);f.KEYS.mkdir();f.BACKUP.mkdir()
    f.boot_fresh()
    target=one(rows("Domain"),lambda x:x["name"]=="example.org")["id"]
    f.cli("create","Domain","--field","name=other.example.net",capture_output=True)
    other=one(rows("Domain"),lambda x:x["name"]=="other.example.net")["id"]
    f.cli("create","Role","--field","description=ReadOnlyFixture","--field","enabledPermissions="+json.dumps(PERMISSIONS,separators=(",",":")),
          capture_output=True)
    role=one(rows("Role"),lambda x:x["description"]=="ReadOnlyFixture")["id"]
    pw=secrets.token_urlsafe(24);other_pw=secrets.token_urlsafe(24)
    for name,password,custom in (("telemetry",pw,True),("private-other",other_pw,False)):
        args=["create","Account/User","--field","name="+name,"--field","domainId="+other,
              "--field","credentials="+json.dumps({"0":{"@type":"Password","secret":password}},separators=(",",":"))]
        if custom:args+=["--field","roles="+json.dumps({"@type":"Custom","roleIds":{role:True}},separators=(",",":"))]
        f.cli(*args,capture_output=True)
    accounts=rows("Account")
    print("Synthetic account row count",len(accounts),"fields",sorted(set().union(*(x.keys() for x in accounts))),flush=True)
    svc=one(accounts,lambda x:x.get("name")=="telemetry")["id"]
    alice=one(accounts,lambda x:x.get("name")=="alice")["id"]
    source=f.ENV["STALWART_URL"];host=f.HOST
    admin=transport(source,basic("admin","bootstrap-secret"),fixture=True,fixture_host=host)
    # Recovery admin is confined to disposable setup; key generated for the
    # dedicated role, with Replace permissions. Token never printed.
    m,p=admin("x:ApiKey/set",{"accountId":svc,"create":{"probe":{"description":"Synthetic-count-only",
       "permissions":{"@type":"Replace","permissions":PERMISSIONS}}}})
    assert m=="x:ApiKey/set" and "probe" in p.get("created",{}),"fixture_api_key_creation"
    secret=p["created"]["probe"].get("secret")
    assert isinstance(secret,str) and secret.startswith("API_"),"fixture_api_key_secret"
    req=transport(source,"Bearer "+secret,fixture=True,fixture_host=host)
    inst,tenant,vps=(uuid.uuid4().hex for _ in range(3))
    adapter=CountAdapter(req,inst,tenant,target)
    out=adapter.accounts(inst,tenant)
    expected_target=sum(x.get("domainId")==target for x in accounts)
    expected_other=sum(x.get("domainId")==other for x in accounts)
    print("Fixture domain aggregate observed",out["account_objects"],"expected",expected_target,"other",expected_other,flush=True)
    assert expected_target>=4 and expected_other==2 and out["account_objects"]==expected_target and out["account_usage_bytes"] is None and out["quota_bytes"] is None,"fixture_count"
    try:adapter.accounts(inst,uuid.uuid4().hex)
    except AdapterGate as e:assert str(e)=="tenant_scope"
    else:raise AssertionError("adapter scope bypass")
    # Native Community permission is not domain-scoped; a direct credential
    # can query the other synthetic domain. This is evidence of limitation,
    # not a capability to expose. Never export this bearer credential.
    method,raw=req("x:Account/query",{"filter":{"domainId":other},"limit":1,"calculateTotal":True})
    assert method=="x:Account/query" and raw["total"]==expected_other,"community_native_scope_characterization"
    deny(req,"x:Account/get",{"ids":[alice],"properties":["credentials"]})
    deny(req,"x:Domain/query",{"filter":{},"limit":1,"calculateTotal":True})
    deny(req,"x:QueuedMessage/query",{"filter":{},"limit":1,"calculateTotal":True})
    deny(req,"Email/query",{"accountId":alice,"limit":1},(CORE,MAIL))
    deny(req,"Email/get",{"accountId":alice,"ids":["a"],"properties":["bodyValues"]},(CORE,MAIL))
    deny(req,"x:Account/set",{"update":{alice:{"description":"should-not-change"}}})
    deny(req,"x:Account/set",{"update":{alice:{"credentials/0/secret":"fixture-denied"}}})
    deny(req,"x:ApiKey/set",{"accountId":alice,"create":{"forbidden":{"description":"fixture-denied"}}})
    assert adapter.accounts(inst,tenant)==out
    binding=Binding(uuid.uuid4().hex,inst,tenant,"stalwart",secrets.token_bytes(32),vps)
    bridge=ReadOnlyCollectors(binding,StalwartCountProvider(adapter,vps))
    db=TelemetryStore(f.ROOT/"telemetry.sqlite",[binding]);doc,signature=bridge.collect(1)
    assert db.ingest(doc,signature)=="INGESTED"
    projected=db.read_model("master")[tenant]["signals"]["stalwart"]["data"]
    assert projected==out and projected["quota_bytes"] is None;db.close()
    assert f.ready("alice@example.org","test-pass-123"),"original_auth_preserved"
    print("STALWART_READONLY_PASS: exact role, bearer Replace query-only; configured zone count matches exact synthetic inventory; cross-tenant adapter denied; native Community raw key domain-broad; Gets/mail/admin/credential changes denied",flush=True)

if __name__=="__main__":main()
