"""Source-side automated bounded window candidate; no default transfer.
Only the separately approved, root-owned, exact two-account configuration can
call execute_automated. Existing independent target timer remains mandatory.
"""
import functools,hashlib,http.client,json,os,pathlib,re,ssl,stat,time
from source_stream_contract import require
from envelope_job import private_read
from dual_window_scheduler import POLICY,run
from window_root_adapter import PinnedV2,RootLane,load,stop_marker
from window_job import protected_db
from window_health import verify_health

class LeafPinnedV2(PinnedV2):
    def __init__(self,*args,leaf_sha):
        require(re.fullmatch(r"[0-9a-f]{64}",leaf_sha) is not None,"leaf pin")
        self.leaf_sha=leaf_sha
        super().__init__(*args)
    def connection(self):
        return self._connect(180)
    def _connect(self,timeout):
        c=http.client.HTTPSConnection(self.hostname,self.port,context=self.context,timeout=timeout)
        try:
            c.connect()
            require(c.sock.getpeername()[0]==self.peer and c.sock.version() in ("TLSv1.2","TLSv1.3") and hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()==self.leaf_sha,"exact independent TLS leaf/peer")
            return c
        except BaseException:c.close();raise
    def health(self):
        c=self._connect(5)
        try:
            c.request("GET","/migration/status",headers={"Host":self.hostname+":"+str(self.port),"Authorization":self.auth})
            r=c.getresponse();require(r.status==200 and r.getheader("Content-Type")=="application/json","health response")
            b=r.read(8193);require(len(b)<=8192,"bounded health response")
            return json.loads(b)
        finally:c.close()

class BoundaryHealth:
    def __init__(self,fetch,work_until,expires,clock=time.time,operator=lambda:False):
        self.fetch=fetch;self.work_until=work_until;self.expires=expires;self.clock=clock;self.operator=operator
        self.previous=0;self.stopped=False;self.reason=None
    def __call__(self):
        if self.stopped:return True
        try:
            if self.operator():self.reason="operator"
            else:
                self.previous=verify_health(self.fetch(),self.work_until,self.expires,self.clock(),self.previous)
                return False
        except Exception:self.reason="health_rejected"
        self.stopped=True
        print("AUTOMATED_BOUNDARY_STOP",self.reason,flush=True)
        return True

class DurableWindow:
    def __init__(self,directory,window,cap):
        p=pathlib.Path(directory);require(p.is_absolute() and p.resolve()==p,"protected directory")
        s=p.stat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,"private checkpoint parent")
        require(re.fullmatch(r"[A-Za-z0-9_-]{16,128}",window),"window")
        self.path=p/("automated-"+window+".jsonl")
        self.fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            self.write({"event":"opened","windowId":window,"caps":cap})
            dfd=os.open(str(p),os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
            try:os.fsync(dfd)
            finally:os.close(dfd)
        except BaseException:os.close(self.fd);raise
        self.cap=cap;self.prev={"wave":0,"verified":0,"bytes":0,"counts":[0,0],"bytes_by_lane":[0,0]}
    def write(self,row):
        b=(json.dumps(row,separators=(",",":"),sort_keys=True)+"\n").encode()
        while b:
            n=os.write(self.fd,b);require(n>0,"checkpoint write");b=b[n:]
        os.fsync(self.fd)
    def checkpoint(self,o):
        require(set(o)==set(self.prev) and o["wave"]==self.prev["wave"]+1,"wave order")
        require(len(o["counts"])==len(o["bytes_by_lane"])==2 and sum(o["counts"])==o["verified"] and sum(o["bytes_by_lane"])==o["bytes"],"checkpoint totals")
        require(all(type(v)==int and v>=0 for v in [o["wave"],o["verified"],o["bytes"],*o["counts"],*o["bytes_by_lane"]]),"checkpoint values")
        require(self.prev["verified"]<o["verified"]<=self.cap["max_messages"] and self.prev["bytes"]<o["bytes"]<=self.cap["max_bytes"] and all(a<=b for k in ("counts","bytes_by_lane") for a,b in zip(self.prev[k],o[k])),"checkpoint cap")
        self.write({"event":"verified_boundary",**o});self.prev=o
    def final(self,result,reason):
        self.write({"event":"finished","result":result,"stopReason":reason,"independentCleanupRequired":result["status"]=="CLEANUP_UNCONFIRMED"})
    def close(self):os.close(self.fd)

def persistent_parent(path):
    p=pathlib.Path(path).parent
    require(p.is_absolute() and p.resolve()==p and not any(p==q or q in p.parents for q in map(pathlib.Path,("/tmp","/dev/shm","/run"))),"checkpoint must survive reboot")
    s=p.stat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,"private persistent checkpoint parent")
    mounts=[]
    for line in pathlib.Path("/proc/self/mountinfo").read_text().splitlines():
        left,right=line.split(" - ",1);mount=left.split()[4]
        mount=re.sub(r"\\([0-7]{3})",lambda m:chr(int(m.group(1),8)),mount)
        q=pathlib.Path(mount)
        if p==q or q in p.parents:mounts.append((len(q.parts),right.split()[0]))
    require(mounts,"ledger filesystem unknown")
    depth=max(x[0] for x in mounts)
    require(all(fs not in ("tmpfs","ramfs","devtmpfs") for n,fs in mounts if n==depth),"nonpersistent ledger filesystem")
    return p

def private_digest(path):
    p=pathlib.Path(path)
    require(p.is_absolute() and p.resolve()==p,"absolute ledger")
    # A source operator must checkpoint/close SQLite before making the exact
    # copy. Any nonempty WAL/rollback journal or symlink fails closed.
    for suffix in ("-wal","-journal"):
        q=pathlib.Path(str(p)+suffix)
        try:
            st=q.lstat();require(stat.S_ISREG(st.st_mode) and st.st_size==0,"uncheckpointed ledger")
        except FileNotFoundError:pass
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,"private ledger")
        h=hashlib.sha256()
        while True:
            b=os.read(fd,1024*1024)
            if not b:break
            h.update(b)
        t=os.fstat(fd);require((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns),"ledger changed while reading")
        return h.digest()
    finally:os.close(fd)

def base_copy(c):
    old,staged=c["originalJournal"],c["stagedJournal"]
    a,b=os.stat(old),os.stat(staged)
    require((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino),"separate staged copy")
    parent=persistent_parent(staged)
    for path in (old,staged):
        db=protected_db(path)
        try:require(db.execute("PRAGMA quick_check").fetchall()==[("ok",)],"ledger integrity")
        finally:db.close()
    digest=private_digest(old)
    require(digest==private_digest(staged),"staged journal is not exact checkpoint copy")
    return parent,digest

def execute_automated(config_path,approved_policy_path):
    c=load(config_path)
    a=json.loads(private_read(approved_policy_path,8192))
    require(set(a)=={"windowId","leafSha256","caps"} and a["windowId"]==c["windowId"] and re.fullmatch(r"[0-9a-f]{64}",a["leafSha256"]),"approval window/leaf")
    cap=a["caps"];require(type(cap)==dict and set(cap)=={"max_messages","max_bytes"} and all(type(v)==int and 0<v<=POLICY[k] for k,v in cap.items()),"explicit cap")
    # O_EXCL launch marker persists even on crash, no automated same-window retry.
    parent,base_digest=base_copy(c)
    with_scope=DurableWindow(parent,c["windowId"],cap)
    try:
        factory=functools.partial(LeafPinnedV2,leaf_sha=a["leafSha256"])
        monitors=[]
        for lane in c["lanes"]:
            t=json.loads(private_read(lane["tokenFile"],4096));require(set(t)=={"id","secret"} and t["id"]==lane["accountId"],"monitor exact account")
            client=factory(c["hostname"],c["port"],c["peer"],c["ca"],t["id"],t["secret"])
            monitors.append(client)
            verify_health(client.health(),c["workUntil"],c["expires"],time.time())
        gate=BoundaryHealth(monitors[0].health,c["workUntil"],c["expires"],operator=lambda:stop_marker(c))
        now=time.time();pol={**POLICY,**cap,"work_seconds":int(c["workUntil"]-now),"drain_seconds":int(c["drainUntil"]-c["workUntil"]),"ttl_seconds":int(c["expires"]-now)}
        def cleanup(deadline):
            try:
                e=json.loads(private_read(c["completionEvidence"]))
                return e=={"windowId":c["windowId"],"allKeysRevoked":True,"gatewayAbsent":True,"portClosed":True,"rulesRemoved":True,"motorUnchanged":True}
            except (OSError,ValueError):return False
        result=run([lambda lane=lane:RootLane(c,lane,client_class=factory) for lane in c["lanes"]],policy=pol,cleanup=cleanup,stop_requested=gate,checkpoint=with_scope.checkpoint)
        require(private_digest(c["originalJournal"])==base_digest,"original ledger changed; halt and audit")
        with_scope.final(result,gate.reason)
        return result
    finally:with_scope.close()

def pair_plan(records):
    """Dry-run sequencing: no token creation; odd final account is explicitly deferred."""
    require(type(records)==list,"plan")
    eligible=[];excluded={}
    for r in records:
        require(type(r)==dict and set(r)=={"id","compatible","foldersExact","unresolved","eligibleMessages"} and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",r["id"]) and all(type(r[k])==bool for k in ("compatible","foldersExact","unresolved")) and type(r["eligibleMessages"])==int and r["eligibleMessages"]>=0,"plan record")
        if not r["compatible"]:excluded[r["id"]]="verifier"
        elif not r["foldersExact"]:excluded[r["id"]]="folders"
        elif r["unresolved"]:excluded[r["id"]]="validation_only"
        elif r["eligibleMessages"]==0:excluded[r["id"]]="no_messages"
        else:eligible.append((r["eligibleMessages"],r["id"]))
    require(len({r["id"] for r in records})==len(records),"duplicate accounts")
    eligible.sort(reverse=True)
    pairs=[(eligible[i][1],eligible[i+1][1]) for i in range(0,len(eligible)-1,2)]
    if len(eligible)%2:excluded[eligible[-1][1]]="single_lane_review"
    return {"pairs":pairs,"excluded":excluded}
