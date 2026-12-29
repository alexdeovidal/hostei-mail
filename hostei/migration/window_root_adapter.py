"""Reviewed operator-facing source adapter for a future approved v2 window.
No default execution, no production endpoints, no provisioning or firewall ops.
The target's independently armed rollback timer & permission are prerequisites.
"""
import fcntl,hashlib,http.client,ipaddress,json,os,pathlib,re,sqlite3,stat,sys,time
from source_stream_contract import require,component
from dual_window_scheduler import POLICY,run,bounded_plan,MIB
from window_job import protected_db,WindowSource,check_counts
from envelope_job import private_read
from pinned_https_jmap import PinnedJmap
from envelope_sender import send_new
from indexed_jmap_runner import schema
from receipt_v2 import schema as uid_schema,assert_legacy_reconciled

class PinnedV2(PinnedJmap):
    def connection(self):
        c=http.client.HTTPSConnection(self.hostname,self.port,context=self.context,timeout=180)
        c.connect()
        require(c.sock.getpeername()[0]==self.peer and c.sock.version() in ("TLSv1.2","TLSv1.3"),"TLS peer")
        return c

def load(path):
    require(os.geteuid()==0,"root-owned approved source operation only")
    c=json.loads(private_read(path))
    require(set(c)=={"windowId","domain","root","index","originalJournal","stagedJournal","sourceIp","peer","hostname","port","ca","refKey","workUntil","drainUntil","expires","rollbackArmedEvidence","completionEvidence","lanes"},"config shape")
    require(re.fullmatch(r"[a-zA-Z0-9_-]{16,128}",c["windowId"]),"window ID")
    require(re.fullmatch(r"[a-z0-9.-]+",c["domain"]) and c["root"]=="/var/vmail/"+c["domain"],"source root/domain")
    require(ipaddress.ip_address(c["sourceIp"]).version==4 and ipaddress.ip_address(c["peer"]).version==4 and c["sourceIp"]!=c["peer"],"exclusive IPv4 pins")
    require(re.fullmatch(r"[a-z0-9.-]+",c["hostname"]) and type(c["port"])==int and 1024<=c["port"]<=65535,"destination pin")
    now=time.time()
    require(now+240<c["workUntil"]<=now+45*60 and c["workUntil"]<c["drainUntil"]<=c["workUntil"]+15*60 and c["drainUntil"]<c["expires"]<=now+90*60,"window deadlines")
    for file in ("index","originalJournal","stagedJournal"):
        p=pathlib.Path(c[file]);require(p.is_absolute() and p.resolve()==p and p.is_file(),"protected path")
    a=os.stat(c["originalJournal"]);b=os.stat(c["stagedJournal"])
    require((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino),"staged journal must be separate original")
    for p in ("index","originalJournal","stagedJournal","ca","refKey","rollbackArmedEvidence"):
        require(pathlib.Path(c[p]).is_absolute(),"absolute protected files")
    old=protected_db(c["originalJournal"]);old.close()
    j=protected_db(c["stagedJournal"]);j.close()
    require(len(c["lanes"])==2,"exact two lanes")
    for lane in c["lanes"]:
        require(set(lane)=={"account","accountId","tokenFile","boxes","custom"},"lane config")
        require(re.fullmatch(r"[a-z0-9_.+-]+",lane["account"]) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",lane["accountId"]),"account IDs")
        require(type(lane["boxes"])==dict and lane["boxes"] and len(lane["boxes"])==len(set(lane["boxes"].values())),"injective boxes")
        require(all(f.split("/")[0]==lane["account"] and all(component(x) for x in f.split("/")) for f in lane["boxes"]),"source folder scope")
        require(type(lane["custom"])==dict and set(lane["custom"])<=set(lane["boxes"]),"custom scope")
        require(pathlib.Path(lane["tokenFile"]).is_absolute(),"protected token path")
    require(len({l["account"] for l in c["lanes"]})==2 and len({l["accountId"] for l in c["lanes"]})==2,"distinct accounts")
    # Operator evidence is nonsecret, root-owned mode0600, not itself a timer.
    e=json.loads(private_read(c["rollbackArmedEvidence"]))
    require(e=={"windowId":c["windowId"],"sourceIp":c["sourceIp"],"peer":c["peer"],"port":c["port"],"expires":c["expires"],"timerArmed":True,"outsiderDenied":True,"sourcePinVerified":True},"independent rollback evidence")
    return c

class RootLane:
    def __init__(self,c,lane,client_class=PinnedV2):
        self.c=c;self.l=lane;self.account=lane["account"];self.cursor=0
        self.src=WindowSource({"domain":c["domain"],"account":self.account,"root":c["root"],"index":c["index"]})
        self.j=protected_db(c["stagedJournal"],True);schema(self.j);uid_schema(self.j)
        self.j.execute("PRAGMA synchronous=FULL")
        lp=pathlib.Path(c["stagedJournal"]).parent/("window-"+hashlib.sha256(self.account.encode()).hexdigest()+".lock")
        self.lock=os.open(lp,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            st=os.fstat(self.lock);require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077,"private lock")
            fcntl.flock(self.lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            t=json.loads(private_read(lane["tokenFile"],4096));require(set(t)=={"id","secret"} and t["id"]==lane["accountId"],"token exact account")
            self.ref=private_read(c["refKey"],32);require(len(self.ref)==32,"reference key")
            self.client=client_class(c["hostname"],c["port"],c["peer"],c["ca"],t["id"],t["secret"])
        except BaseException:
            os.close(self.lock);self.j.close();self.src.db.close();raise
    def preflight(self):
        require(not self.j.execute("SELECT 1 FROM receipts WHERE account=? AND state!='verified'",(self.account,)).fetchone(),"unresolved receipt")
        assert_legacy_reconciled(self.j,self.account)
        self.check_counts()
        return self.l["accountId"]
    def plan(self,n,b):
        return bounded_plan(self.src,self.j,self.account,self.l["boxes"],self.l["custom"],self.cursor,n,b)
    def advance_empty(self,p):
        require(not p["ids"] and p["bytes"]==0,"advance only no write")
        old=self.cursor;self.cursor=p["next_cursor"];return self.cursor>old
    def send(self,p):
        require(time.time()+180<self.c["workUntil"],"deadline before send")
        n,b=send_new(self.j,self.src,p["ids"],self.client,self.l["boxes"],self.l["custom"],self.ref,protocol_version=2)
        require((n,b)==(len(p["ids"]),p["bytes"]),"receipt exact")
        self.cursor=p["next_cursor"]
        print("WINDOW_VERIFIED_COUNT",n,"BYTES",b,flush=True)
        return n,b
    def check_counts(self):check_counts(self.client,self.j,self.account,self.l["boxes"])
    def reconcile_and_close(self,deadline):
        try:
            require(not self.j.execute("SELECT 1 FROM receipts WHERE account=? AND state!='verified'",(self.account,)).fetchone(),"pending write: audited reconciliation required")
            self.check_counts()
        finally:os.close(self.lock);self.j.close();self.src.db.close()

def stop_marker(c):
    """A protected operator request only, checked at scheduler boundaries.
    File is scoped to the verified rollback evidence directory/window. Missing
    means continue; malformed, symlink or unsafe ownership fails closed.
    """
    parent=pathlib.Path(c["rollbackArmedEvidence"]).parent
    require(parent.is_absolute() and parent.resolve()==parent,"stop marker directory")
    st=parent.stat();require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077,"private stop directory")
    p=parent/"window-stop.json"
    try:obj=json.loads(private_read(str(p),1024))
    except FileNotFoundError:return False
    require(obj=={"windowId":c["windowId"],"stopRequested":True},"invalid stop marker")
    print("STOP_REQUESTED_BOUNDARY",flush=True)
    return True

def execute(c,policy_caps):
    # Caller must bind the approved cap explicitly; never silently revert to
    # the scheduler's global ceiling for a smaller staged authorization.
    require(type(policy_caps)==dict and set(policy_caps)=={"max_messages","max_bytes"} and all(type(v)==int and 0<v<=POLICY[k] for k,v in policy_caps.items()),"explicit approved cap")
    now=time.time();pol=dict(POLICY)
    pol.update(policy_caps)
    pol.update({"work_seconds":int(c["workUntil"]-now),"drain_seconds":int(c["drainUntil"]-c["workUntil"]),"ttl_seconds":int(c["expires"]-now)})
    def cleanup(deadline):
        # Source cannot revoke target keys or assert target firewall state. A
        # management operator confirms independent target cleanup via protected
        # evidence; absent evidence is always unconfirmed, never inferred.
        try:
            e=json.loads(private_read(c["completionEvidence"]))
            return e=={"windowId":c["windowId"],"allKeysRevoked":True,"gatewayAbsent":True,"portClosed":True,"rulesRemoved":True,"motorUnchanged":True}
        except (OSError,ValueError):return False
    return run([lambda lane=lane:RootLane(c,lane) for lane in c["lanes"]],policy=pol,cleanup=cleanup,stop_requested=lambda:stop_marker(c))

if __name__=="__main__":
    # Deliberately dry-run only in repository. The actual reviewed deployment
    # package must explicitly authorize invoking execute() after parent/user
    # approval and independent live timer evidence. No hidden bypass.
    try:
        require(len(sys.argv)==2,"protected config only")
        c=load(sys.argv[1]);print("PRE_FLIGHT_CONFIG_AND_TIMER_EVIDENCE_OK; NO TRANSFER")
    except BaseException:
        print("PRE_FLIGHT_REJECTED");sys.exit(1)
