"""Exact target accessory cleanup plan, local only, no live CLI. The caller
must bind newly approved window IDs/labels/handles and independently pin this
file/state. Use separate revoke and verifier invocations. No credential output.
"""
import hashlib,json,re
from source_stream_contract import require

def digest_expr(expr):
    require(type(expr)==list,"rule expressions")
    normalized=[]
    for x in expr:
        require(type(x)==dict,"rule expression")
        # Only nft runtime packet/byte counters vary after setup. Preserve
        # the counter instruction itself and any other fields exactly.
        if set(x)=={"counter"} and isinstance(x["counter"],dict) and set(x["counter"])<={"packets","bytes"}:
            require(all(type(v)==int and v>=0 for v in x["counter"].values()),"nft counter")
            normalized.append({"counter":{}})
        else:normalized.append(x)
    return hashlib.sha256(json.dumps(normalized,separators=(",",":"),sort_keys=True).encode()).hexdigest()

def validate(p):
    require(type(p)==dict and set(p)=={"windowId","manifestHash","maxMessages","gatewayId","gatewayImage","networkId","motorId","rules","port","keys"},"rollback plan")
    require(re.fullmatch(r"[A-Za-z0-9_-]{16,128}",p["windowId"]) and re.fullmatch(r"[0-9a-f]{64}",p["manifestHash"]),"identity")
    require(all(re.fullmatch(r"[0-9a-f]{64}",p[k]) for k in ("gatewayId","networkId","motorId")) and len({p[k] for k in ("gatewayId","networkId","motorId")})==3 and re.fullmatch(r"sha256:[0-9a-f]{64}",p["gatewayImage"]),"exact resource IDs")
    require(type(p["port"])==int and 1024<=p["port"]<=65535 and type(p["maxMessages"])==int and 0<p["maxMessages"]<=10000,"port and cap")
    require(type(p["rules"])==list and 1<=len(p["rules"])<=2,"exact rules")
    for r in p["rules"]:
        require(type(r)==dict and set(r)=={"family","table","chain","handle","comment","exprSha256"} and r["family"]=="inet" and r["table"]=="hostei_guard" and re.fullmatch(r"[A-Za-z0-9_-]+",r["chain"]) and type(r["handle"])==int and r["handle"]>0 and r["comment"]=="hostei-migration-"+p["windowId"] and re.fullmatch(r"[0-9a-f]{64}",r["exprSha256"]),"rule pin")
    require(len({(r["family"],r["table"],r["chain"],r["handle"]) for r in p["rules"]})==len(p["rules"]),"rule duplication")
    require(type(p["keys"])==list and len(p["keys"])==2 and all(type(k)==dict and set(k)=={"accountId","keyId"} and all(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",v) for v in k.values()) for k in p["keys"]),"two exact key IDs")
    require(len({k["accountId"] for k in p["keys"]})==len({(k["accountId"],k["keyId"]) for k in p["keys"]})==2,"distinct account/key pairs")
    return p

def matching_rule(ops,r,owned_handles=None):
    rows=ops.rules(r["family"],r["table"],r["chain"])
    require(type(rows)==list,"nft readback")
    matched=[x for x in rows if x.get("handle")==r["handle"]]
    allowed=owned_handles if owned_handles is not None else {r["handle"]}
    require(len(matched)<=1 and not any(x.get("comment")==r["comment"] and x.get("handle") not in allowed for x in rows),"different handle for window")
    if not matched:return None
    a=matched[0];require(a.get("comment")==r["comment"] and digest_expr(a.get("expr"))==r["exprSha256"],"handle reused or rule changed")
    return a

def gateway_owned(ops,p):
    g=ops.gateway(p["gatewayId"])
    if g is None:return False
    require(g=={"id":p["gatewayId"],"image":p["gatewayImage"],"window":p["windowId"]},"gateway ownership")
    return True

def network_owned(ops,p):
    n=ops.network(p["networkId"])
    if n is None:return None
    require(n["id"]==p["networkId"] and n["window"]==p["windowId"] and set(n["members"])<={p["gatewayId"],p["motorId"]},"network ownership")
    return n

def revoke(p,ops):
    """Try every exact cleanup step independently; failure never blocks targeted
    key revocation, never broadens scope. Safe repeat on already absent items."""
    p=validate(p);ok=True
    def attempt(fn):
        nonlocal ok
        try:fn()
        except Exception:ok=False
    def close_gateway():
        if gateway_owned(ops,p):ops.remove_gateway(p["gatewayId"])
    def remove_rule(r):
        same={x["handle"] for x in p["rules"] if (x["family"],x["table"],x["chain"])==(r["family"],r["table"],r["chain"])}
        if matching_rule(ops,r,same) is not None:ops.remove_rule(r["family"],r["table"],r["chain"],r["handle"])
    def close_network():
        n=network_owned(ops,p)
        if n is not None:
            require(p["gatewayId"] not in n["members"],"gateway still present")
            if p["motorId"] in n["members"]:ops.disconnect(p["networkId"],p["motorId"])
            n=network_owned(ops,p);require(n is None or not n["members"],"network not empty")
            if n is not None:ops.remove_network(p["networkId"])
    def revoke_key(k):
        if ops.key_present(k["accountId"],k["keyId"]):ops.destroy_key(k["accountId"],k["keyId"])
    attempt(close_gateway)
    for r in p["rules"]:attempt(lambda r=r:remove_rule(r))
    attempt(close_network)
    for k in p["keys"]:attempt(lambda k=k:revoke_key(k))
    return ok

def verify(p,ops):
    """Independent readback only, exact IDs; it never deletes or calls revoke.
    Receipt counts are new window ledger only, not full account count.
    """
    p=validate(p)
    for r in p["rules"]:
        require(matching_rule(ops,r) is None,"rule still present")
    require(ops.gateway(p["gatewayId"]) is None and ops.network(p["networkId"]) is None,"temporary resources present")
    require(ops.listener_count(p["port"])==0 and ops.motor_running(p["motorId"]) is True,"network/motor readback")
    require(all(ops.key_present(k["accountId"],k["keyId"]) is False for k in p["keys"]),"key still present")
    verified,pending=ops.receipt_counts()
    require(type(verified)==type(pending)==int and 0<=verified and 0<=pending and verified+pending<=p["maxMessages"],"receipt counts invalid")
    return {"window":p["windowId"],"manifest_hash":p["manifestHash"],"keys_revoked":True,"gateway_absent":True,"port_closed":True,"rules_removed":True,"motor_unchanged":True,"verified":verified,"pending":pending}
