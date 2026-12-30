"""Explicit post-MX source launcher candidate, not invoked by default.
Requires exact existing autonomous_source_candidate package, separate pinned
native approval, exact local target UID proof route approved/qualified.
"""
import functools,hashlib,json,time
from source_stream_contract import require
from envelope_job import private_read
from native_baseline_lab import canonical,digest,is_sha
from native_root_lane_lab import NativeRootLane
from uid_proof_gateway_lab import TLSReadback,MAX_ROWS,MAX_BYTES

def native_policy(raw,pin,c,a,m):
    require(is_sha(pin) and hashlib.sha256(raw).hexdigest()==pin,"native approval pin")
    n=json.loads(raw)
    require(type(n) is dict and set(n)=={"schema","windowId","configSha256","manifestFileSha256","accounts"} and n["schema"]==1 and n["windowId"]==c["windowId"] and n["configSha256"]==a["configSha256"] and n["manifestFileSha256"]==a["manifestFileSha256"],"native approval scope")
    require(type(n["accounts"]) is list and len(n["accounts"])==2 and [x["accountId"] for x in n["accounts"]]==[x["accountId"] for x in c["lanes"]],"native exact lanes")
    out={}
    for x,manifest in zip(n["accounts"],m["lanes"]):
        require(set(x)=={"accountId","specFile","specFileSha256","priorReceiptIdsSha256"} and is_sha(x["specFileSha256"]) and is_sha(x["priorReceiptIdsSha256"]),"native lane pin")
        require(len(manifest["rows"])<=MAX_ROWS and sum(r["bytes"] for r in manifest["rows"])<=MAX_BYTES,"native proof tranche bound")
        data=private_read(x["specFile"],4*1024*1024);require(hashlib.sha256(data).hexdigest()==x["specFileSha256"],"native spec file pin")
        spec=json.loads(data);require(canonical(spec)==data and spec["targetAccount"]==x["accountId"],"native spec identity")
        out[x["accountId"]]=(spec,x["specFileSha256"],x["priorReceiptIdsSha256"])
    return out

def launch(config_path,approval_path,manifest_path,native_approval_path,native_approval_sha):
    # Exact original source launcher dependencies in the existing qualified
    # candidate package. No monkeypatch or implicit module override.
    from autonomous_source_candidate import load_approval,read_linux_sample
    from window_root_adapter import load,stop_marker
    from automated_window import LeafPinnedV2,BoundaryHealth,base_copy,private_digest
    from window_health import verify_health
    from autonomous_manifest_lab import SourceLoadGate
    from autonomous_composed_lab import compose
    c=load(config_path);a,m,p=load_approval(c,config_path,approval_path,manifest_path)
    native=native_policy(private_read(native_approval_path,65536),native_approval_sha,c,a,m)
    parent,original_digest=base_copy(c)
    require(original_digest.hex()==a["originalJournalSha256"] and private_digest(c["index"]).hex()==a["indexSha256"],"immutable pins")
    factory=functools.partial(LeafPinnedV2,leaf_sha=a["leafSha256"])
    monitors=[]
    for lane in c["lanes"]:
        t=json.loads(private_read(lane["tokenFile"],4096));require(set(t)=={"id","secret"} and t["id"]==lane["accountId"],"exact credential")
        client=factory(c["hostname"],c["port"],c["peer"],c["ca"],t["id"],t["secret"]);monitors.append(client)
        verify_health(client.health(),c["workUntil"],c["expires"],time.time())
    gate=BoundaryHealth(monitors[0].health,c["workUntil"],c["expires"],operator=lambda:stop_marker(c))
    lp=a["loadPolicy"];source=SourceLoadGate(lp["minAvailableMiB"],lp["maxLoadPerCPU"],lp["maxIOWaitPct"])
    deadline=time.monotonic()+max(0,c["drainUntil"]-time.time())
    def make(lane):
        aid=lane["accountId"];spec,pin,prior=native[aid];holder={}
        def proof(rows):
            if "client" not in holder:
                holder["client"]=TLSReadback(holder["lane"].client,{"windowId":c["windowId"],"targetAccount":aid,"nativeSpecSha256":pin,"priorReceiptIdsSha256":prior,"expiresAt":int(c["drainUntil"])})
            return holder["client"](rows)
        obj=NativeRootLane(c,lane,spec,pin,proof,lambda:time.monotonic()<deadline and not stop_marker(c),deadline,client_class=factory)
        holder["lane"]=obj;return obj
    lanes=[{**manifest,"factory":lambda lane=lane:make(lane)} for manifest,lane in zip(m["lanes"],c["lanes"])]
    def cleanup(_):
        try:return json.loads(private_read(c["completionEvidence"],8192))
        except (ValueError,OSError):return None
    result=compose(parent,p,lanes,source,read_linux_sample,gate,cleanup)
    require(private_digest(c["index"]).hex()==a["indexSha256"] and private_digest(c["originalJournal"])==original_digest,"immutable source pin changed")
    return result
