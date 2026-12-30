"""Exact scheduler composition lab: immutable manifest, load gate, durable V4
checkpoint, independent cleanup evidence callback. No live entrypoint.
A reviewed deployment must supply authenticated, pinned RootLane factories,
fresh source observations and exact target revocation evidence. This module
does not open network access, provision credentials or operate systemd.
"""
import hashlib,time
from source_stream_contract import require
from automated_window import DurableWindow
from autonomous_lifecycle_lab import Policy,manifest_binding,canonical,completion
from autonomous_manifest_lab import ManifestBoundLane
from dual_window_scheduler import POLICY,run

def compose(parent,approval,lanes,load_gate,load_sample,storage_stop,cleanup_evidence,clock=time.time,mono=time.monotonic):
    """Only invokes already qualified lane adapters; caller must provide
    exact V4 private config, base_copy proof, token scope and timer evidence.
    For now fixture calls this function directly with fake lane factories.
    """
    require(isinstance(approval,Policy) and type(lanes)==list and len(lanes)==2,"approval")
    now=clock();approval.check(now)
    rows=[]
    for lane in lanes:
        require(set(lane)=={"accountDigest","rows","factory"} and lane["accountDigest"] in approval.account_digests and callable(lane["factory"]),"lane plan")
        for x in lane["rows"]:
            require(set(x)=={"id","bytes","rowSha256"},"row shape")
            ref=hashlib.sha256(canonical([x["id"],x["rowSha256"]])).hexdigest()
            rows.append({"account":lane["accountDigest"],"ref":ref,"bytes":x["bytes"]})
    n,b=manifest_binding(approval,rows)
    require(n==approval.max_count and b<=approval.max_bytes and {l["accountDigest"] for l in lanes}==set(approval.account_digests),"exact manifest cap")
    caps={"max_messages":n,"max_bytes":approval.max_bytes}
    # V4 durable once-only marker before any factory or send is invoked.
    d=DurableWindow(parent,approval.window,caps)
    stopped=False;closure=None
    def gate():
        nonlocal stopped
        if stopped:return True
        try:stopped=not load_gate.allow(load_sample(),clock()) or bool(storage_stop())
        except Exception:stopped=True
        return stopped
    def cleanup(deadline):
        nonlocal closure
        evidence=cleanup_evidence(deadline)
        try:
            completion(approval,evidence);closure=evidence;return True
        except Exception:return False
    try:
        p={**POLICY,**caps,"work_seconds":int(approval.work_until-now),"drain_seconds":approval.drain_until-approval.work_until,"ttl_seconds":int(approval.expires-now)}
        result=run([lambda lane=lane:ManifestBoundLane(lane["factory"](),lane["rows"],lane["accountDigest"]) for lane in lanes],policy=p,clock=mono,cleanup=cleanup,stop_requested=gate,checkpoint=d.checkpoint)
        if closure is not None and (closure['verified']!=result['verified'] or closure['pending']):
            result={**result,'status':'RECONCILE_PENDING','errors':result['errors']+1}
        d.final(result,"health_or_storage" if stopped else None)
        return result
    finally:d.close()
