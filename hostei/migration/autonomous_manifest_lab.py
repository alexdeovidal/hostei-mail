"""Manifest binding wrapper for existing dual_window_scheduler (synthetic lab).
No network, server auth, production launcher, or credential creation.
The reviewed source adapter supplies its read-only row() and journal.
"""
import hashlib,json
from source_stream_contract import require

def digest_row(row):
    require(type(row) in (list,tuple) and len(row)==8,"indexed row")
    return hashlib.sha256(json.dumps(list(row),ensure_ascii=True,separators=(",",":")).encode()).hexdigest()

class ManifestBoundLane:
    def __init__(self,lane,rows,expected_account_digest=None):
        self._lane=lane
        self._expected_account_digest=expected_account_digest
        require(type(rows)==list and rows,"explicit manifest rows")
        self._rows={}
        self._position=0;self._verified=set();self._inflight=None
        for item in rows:
            require(type(item)==dict and set(item)=={"id","bytes","rowSha256"} and type(item["id"])==int and item["id"]>0 and item["id"] not in self._rows and type(item["bytes"])==int and 0<item["bytes"]<=30*1024**2,"manifest row")
            require(type(item["rowSha256"])==str and len(item["rowSha256"])==64 and all(x in "0123456789abcdef" for x in item["rowSha256"]),"manifest row digest")
            self._rows[item["id"]]=item
        self._order=list(self._rows)
        require(self._order==sorted(self._order),"manifest deterministic order")
    def preflight(self):
        # Every manifest entry has to match the pinned snapshot before any
        # network/APPEND. Live source fs metadata guard in send_new still applies.
        for rid in self._order:self._check_row(rid)
        identity=self._lane.preflight()
        if self._expected_account_digest is not None:
            require(isinstance(identity,str) and hashlib.sha256(identity.encode()).hexdigest()==self._expected_account_digest,"wrong destination account binding")
        return identity
    def _check_row(self,rid):
        require(type(rid)==int and rid in self._rows and rid not in self._verified,"outside immutable manifest")
        row=self._lane.src.row(rid);want=self._rows[rid]
        require(row[4]==want["bytes"] and digest_row(row)==want["rowSha256"],"indexed row drift")
        return want["bytes"]
    def _check_plan(self,p):
        ids=p["ids"]
        require(type(ids)==list and self._position+len(ids)<=len(self._order),"manifest bound")
        require(ids==self._order[self._position:self._position+len(ids)],"unexpected plan or skipped manifest record")
        require(sum(self._check_row(rid) for rid in ids)==p["bytes"],"manifest byte mismatch")
    def plan(self,n,b):
        require(self._inflight is None,"ambiguous prior plan")
        p=self._lane.plan(n,b);self._check_plan(p)
        if p.get("end"):require(self._position==len(self._order),"manifest incomplete at index end")
        return p
    def advance_empty(self,p):
        require(not p["ids"],"not empty");self._check_plan(p)
        return self._lane.advance_empty(p)
    def send(self,p):
        require(self._inflight is None and p["ids"],"no duplicate execution")
        self._check_plan(p);self._inflight=tuple(p["ids"])
        # Any exception leaves _inflight set, so same process cannot send
        # again. V4 durable O_EXCL launch marker handles process crash.
        n,b=self._lane.send(p)
        require((n,b)==(len(p["ids"]),p["bytes"]),"manifest receipt totals")
        self._verified.update(self._inflight);self._position+=n;self._inflight=None
        return n,b
    def check_counts(self):
        return self._lane.check_counts()
    def reconcile_and_close(self,deadline):
        try:
            self._lane.reconcile_and_close(deadline)
        finally:
            require(self._inflight is None,"validation-only unfinished attempt")

class SourceLoadGate:
    """Only accepts locally sampled aggregate observations; sticky stop.
    Bounds chosen and fixed privately by operator, no fallback defaults."""
    def __init__(self,min_available_mib,max_load_per_cpu,max_iowait):
        require(type(min_available_mib)==int and min_available_mib>=1024 and type(max_load_per_cpu) in (int,float) and 0<max_load_per_cpu<=2 and type(max_iowait) in (int,float) and 0<=max_iowait<=15,"load guard bounds")
        self.min_available_mib=min_available_mib;self.max_load_per_cpu=max_load_per_cpu;self.max_iowait=max_iowait;self.stopped=False;self.last=None
    def allow(self,s,now):
        if self.stopped:return False
        try:
            require(type(s)==dict and set(s)=={"sampledAt","availableMiB","loadPerCPU","ioWaitPct","swapIO","postfixActive","dovecotActive"},"sample")
            require(type(s["sampledAt"]) in (float,int) and 0<=now-s["sampledAt"]<=10 and (self.last is None or s["sampledAt"]>=self.last),"stale sample")
            require(type(s["availableMiB"])==int and s["availableMiB"]>=self.min_available_mib and type(s["loadPerCPU"]) in (float,int) and 0<=s["loadPerCPU"]<=self.max_load_per_cpu and type(s["ioWaitPct"]) in (float,int) and 0<=s["ioWaitPct"]<=self.max_iowait,"source load exceeded")
            require(type(s["swapIO"])==int and s["swapIO"]==0 and s["postfixActive"] is True and s["dovecotActive"] is True,"source unhealthy")
            self.last=s["sampledAt"];return True
        except (ValueError,TypeError,KeyError,RuntimeError):
            self.stopped=True;return False
        except Exception:
            self.stopped=True;return False
