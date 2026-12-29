"""Autonomous job lifecycle contract, synthetic-only; no live entrypoint.
This module does not authorize, provision, revoke, contact a provider or APPEND.
A separate reviewed driver must bind its decisions to exact scoped V4 services.
"""
import hashlib,json,os,pathlib,re,sqlite3,stat,time
from dataclasses import dataclass

class Stop(ValueError): pass
def require(ok):
    if not ok: raise Stop("autonomous contract rejected")
def canonical(o):
    return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()

@dataclass(frozen=True)
class Policy:
    window:str
    manifest_sha256:str
    account_digests:tuple
    max_count:int
    max_bytes:int
    work_until:int
    drain_until:int
    expires:int
    def check(self,now):
        require(re.fullmatch(r"[A-Za-z0-9_-]{16,128}",self.window) is not None)
        require(re.fullmatch(r"[0-9a-f]{64}",self.manifest_sha256) is not None)
        require(type(self.account_digests)==tuple and len(set(self.account_digests))==2 and all(re.fullmatch(r"[0-9a-f]{64}",x) for x in self.account_digests))
        require(type(self.max_count)==int and 0<self.max_count<=10000 and type(self.max_bytes)==int and 0<self.max_bytes<=4*1024**3)
        require(all(type(x)==int for x in (self.work_until,self.drain_until,self.expires)))
        require(now<self.work_until<=now+45*60 and self.work_until<self.drain_until<=self.work_until+15*60 and self.drain_until<self.expires<=now+90*60)

def manifest_binding(policy,rows):
    """Scope only: row refs are hashes of private metadata, never MIME/body."""
    require(type(rows)==list and 0<len(rows)<=policy.max_count)
    seen=set();total=0;counts=set()
    for row in rows:
        require(type(row)==dict and set(row)=={"account","ref","bytes"} and row["account"] in policy.account_digests and re.fullmatch(r"[0-9a-f]{64}",row["ref"]))
        ident=(row["account"],row["ref"]);require(ident not in seen);seen.add(ident);counts.add(row["account"])
        require(type(row["bytes"])==int and 0<row["bytes"]<=30*1024**2);total+=row["bytes"]
    require(counts==set(policy.account_digests) and total<=policy.max_bytes)
    require(hashlib.sha256(canonical(rows)).hexdigest()==policy.manifest_sha256)
    return len(rows),total

def private_parent(path):
    p=pathlib.Path(path);require(p.is_absolute() and p.resolve()==p and p.is_dir())
    st=p.stat();require(st.st_uid==os.geteuid() and not st.st_mode&0o077)
    return p
def persist_once(parent,window,obj):
    """Once per exact ID, fsync. Crash before/after commit cannot relaunch."""
    p=private_parent(parent);require(re.fullmatch(r"[A-Za-z0-9_-]{16,128}",window))
    fd=os.open(p/(window+".intent"),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        b=canonical(obj)+b"\n"
        while b:
            n=os.write(fd,b);require(n>0);b=b[n:]
        os.fsync(fd);directory=os.open(p,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        try:os.fsync(directory)
        finally:os.close(directory)
    finally:os.close(fd)

class Supervisor:
    """Target decision only. Driver separately enforces ingress closure/revoke.
    Independent hard expiry must remain armed even if this process dies.
    A healthy source heartbeat is a local authenticated aggregate, not mail.
    No new writes after request_stop; drain normal inflight then revoke.
    """
    def __init__(self,policy,baseline_count,expected_new,now):
        policy.check(now);require(type(baseline_count)==int and baseline_count>=0 and type(expected_new)==int and 0<expected_new<=policy.max_count)
        self.p=policy;self.base=baseline_count;self.expected=expected_new;self.prev_verified=baseline_count;self.prev_time=now;self.stop_at=None;self.reason=None
    def evaluate(self,now,view):
        require(type(now) in (int,float))
        if now>=self.p.expires:return "EMERGENCY_REVOKE_PRESERVE_PENDING"
        if now<self.prev_time:
            self.reason="clock_regression";self.stop_at=now
        self.prev_time=now
        if self.stop_at is None:
            try:
                require(type(view)==dict and set(view)=={"window","verified","pending","inflight","heartbeat","storage_ok","source_ok","engine_ok","worker_done","worker_error"})
                require(view["window"]==self.p.window and all(type(view[k])==int and view[k]>=0 for k in ("verified","pending","inflight")))
                require(self.prev_verified<=view["verified"]<=self.base+self.expected and view["inflight"]<=2 and view["verified"]+view["pending"]<=self.base+self.expected)
                require(type(view["heartbeat"]) in (float,int) and 0<=now-view["heartbeat"]<=30)
                require(all(type(view[k])==bool for k in ("storage_ok","source_ok","engine_ok","worker_done","worker_error")))
                self.prev_verified=view["verified"]
                if not (view["storage_ok"] and view["source_ok"] and view["engine_ok"]):self.reason="health"
                elif view["worker_error"]:self.reason="worker_error"
                elif view["worker_done"]:self.reason="worker_done"
                elif now>=self.p.work_until:self.reason="deadline"
                elif view["verified"]==self.base+self.expected:self.reason="cap"
            except (TypeError,ValueError,KeyError):
                self.reason="invalid_or_stale"
            if self.reason is not None:self.stop_at=now
        if self.stop_at is None:return "RUN"
        # Close admission immediately. Never interpret missing view as drained.
        # Driver must prove target-side no inflight and source final readback;
        # if no proof, hard deadline revokes without claiming completion.
        if now>=self.p.drain_until:return "REVOKE_PRESERVE_PENDING"
        valid_drained=(isinstance(view,dict) and view.get("window")==self.p.window and type(view.get("heartbeat")) in (float,int) and 0<=now-view["heartbeat"]<=30 and type(view.get("inflight"))==int and view.get("inflight")==0)
        if valid_drained and now-self.stop_at>=15:return "REVOKE_AFTER_DRAIN"
        return "STOP_NEW_ADMISSION_DRAIN"

def completion(policy,evidence):
    """Completion only after independent exact scope readback, never from exit."""
    require(type(evidence)==dict and set(evidence)=={"window","keys_revoked","gateway_absent","port_closed","rules_removed","motor_unchanged","pending","verified","manifest_hash"})
    require(evidence["window"]==policy.window and evidence["manifest_hash"]==policy.manifest_sha256)
    require(all(evidence[k] is True for k in ("keys_revoked","gateway_absent","port_closed","rules_removed","motor_unchanged")))
    require(type(evidence["pending"])==type(evidence["verified"])==int and 0<=evidence["pending"] and 0<=evidence["verified"] and evidence["pending"]+evidence["verified"]<=policy.max_count)
    return "VALIDATION_ONLY" if evidence["pending"] else "CLOSED_CHECKPOINT"

def recover_action(state):
    """Never auto-resend on missing ACK, even if a fresh session could be made."""
    require(state in ("reserved","append_started","verified","unknown"))
    return "SKIP_VERIFIED" if state=="verified" else "READ_ONLY_RECONCILE"
