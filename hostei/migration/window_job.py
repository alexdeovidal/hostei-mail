"""Operator-authorized bounded migration window, no hard-coded customer data.
This command does not provision accounts, credentials, folders, alter flags on
source, delete messages, or cut MX. The root-only approved config must bind
exact source domain/account, indexed snapshot, destination identity and folder
mapping. Destination must not receive ordinary mail before final delta.
"""
import collections,fcntl,hashlib,json,os,pathlib,re,sqlite3,stat,sys,time
from envelope_job import private_read,Source,schema,keywords,PinnedJmap,send_new
from source_stream_contract import require,component
from envelope_sender import MAX_MIME,MAX_COUNT,MAX_TOTAL
def protected_db(path,write=False):
    fd=os.open(path,(os.O_RDWR if write else os.O_RDONLY)|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_mode&0o077==0,"private database required")
    finally:os.close(fd)
    p=pathlib.Path(path);require(p.resolve()==p,"absolute nonsymlink database")
    return sqlite3.connect(str(p) if write else p.as_uri()+"?mode=ro",uri=not write,timeout=15)
class WindowSource(Source):
    def __init__(self,c):
        domain=c["domain"];account=c["account"]
        require(re.fullmatch(r"[a-z0-9.-]+",domain) and re.fullmatch(r"[a-z0-9_.+-]+",account),"domain/account")
        self.root=pathlib.Path(c["root"])
        require(self.root==pathlib.Path("/var/vmail")/domain and self.root.resolve()==self.root and self.root.is_dir(),"approved source root")
        self.accounts={account};self.db=protected_db(c["index"])
        require(self.db.execute("SELECT domain,status FROM checkpoint").fetchall()==[(domain,"INVENTORIED_ONLY")],"checkpoint mismatch")
def check_counts(client,j,account,boxes,native_gate=None,uid_readback=None):
    # Post-cutover opt-in only through separately qualified native identity gate.
    # No count offsets, no fake receipts, and unchanged legacy default.
    require((native_gate is None)==(uid_readback is None),"native gate/readback pair")
    if native_gate is not None:
        from native_baseline_lab import FrozenNativeBaseline
        require(isinstance(native_gate,FrozenNativeBaseline),"qualified native gate")
        return native_gate.check(client,j,account,boxes,uid_readback)
    # Per-folder, not solely sum. Extra destination folders must be empty.
    rows=client.call("Mailbox/get",{})["list"]
    actual={x["id"]:x["totalEmails"] for x in rows}
    require(len(actual)==len(rows) and set(boxes.values())<=set(actual),"mailbox mapping")
    expected=collections.Counter()
    for folder,n in j.execute("SELECT logical_folder,count(*) FROM receipts WHERE account=? AND state='verified' GROUP BY logical_folder",(account,)):
        require(folder in boxes,"verified folder missing");expected[boxes[folder]]+=n
    require(all(actual[k]==expected[k] for k in actual),"destination diverges from verified journal")
def load_config(path):
    c=json.loads(private_read(path));require(set(c)=={"domain","account","accountId","root","index","journal","hostname","peer","port","ca","tokenFile","refKey","boxes","custom","expires","maxSeconds","maxBatches","maxItems","targetBytes"},"config shape")
    require(os.geteuid()==0 and type(c["expires"]) in (int,float) and c["expires"]>time.time()+120,"approved window")
    require(type(c["maxSeconds"])==int and 1<=c["maxSeconds"]<=1800 and type(c["maxBatches"])==int and 1<=c["maxBatches"]<=500,"execution bounds")
    require(type(c["maxItems"])==int and 1<=c["maxItems"]<=MAX_COUNT and type(c["targetBytes"])==int and 1<=c["targetBytes"]<=MAX_TOTAL,"batch bounds")
    require(type(c["boxes"])==dict and c["boxes"] and len(set(c["boxes"].values()))==len(c["boxes"]),"folder mapping injective")
    require(all(f.split("/")[0]==c["account"] and all(component(x) for x in f.split("/")) for f in c["boxes"]),"folder mapping outside account")
    require(type(c["custom"])==dict and set(c["custom"])<=set(c["boxes"]),"custom flags mapping")
    return c
def batches(source,j,c):
    account=c["account"];chosen=[];used=0;deferred=collections.Counter()
    q=source.db.execute("SELECT rowid FROM source_index WHERE substr(relative_path,1,?)=? ORDER BY rowid",(len(account)+1,account+"/"))
    for rid, in q:
        r=source.row(rid)
        prior=j.execute("SELECT state FROM receipts WHERE account=? AND logical_folder=? AND source_key=?",(account,r[1],r[2])).fetchone()
        if prior:
            require(prior[0]=="verified","pending receipt; isolate account");continue
        if r[4]>MAX_MIME:deferred["oversize"]+=1;continue
        if r[4]==0:deferred["empty"]+=1;continue
        require(r[1] in c["boxes"],"missing folder mapping")
        flags=r[0].split("/")[-1].partition(":2,")[2]
        if "T" in flags or "P" in flags:deferred["deleted_or_passed"]+=1;continue
        keywords(r[0].split("/")[-1],c["custom"].get(r[1],{}))
        if chosen and (len(chosen)>=c["maxItems"] or used+r[4]>c["targetBytes"]):
            yield chosen,used,None;chosen=[];used=0
        chosen.append(rid);used+=r[4]
        require(used<=MAX_TOTAL,"envelope hard limit")
    if chosen:yield chosen,used,None
    yield [],0,deferred
def main(path):
    c=load_config(path);source=WindowSource(c);j=protected_db(c["journal"],True);schema(j)
    j.execute("PRAGMA synchronous=FULL")
    account=c["account"];lockpath=pathlib.Path(c["journal"]).parent/("window-"+hashlib.sha256(account.encode()).hexdigest()+".lock")
    lock=os.open(lockpath,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(lock);require(st.st_uid==0 and stat.S_ISREG(st.st_mode) and not st.st_mode&0o077,"private lock")
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(not j.execute("SELECT 1 FROM receipts WHERE account=? AND state<>'verified' LIMIT 1",(account,)).fetchone(),"unreconciled receipt")
        t=json.loads(private_read(c["tokenFile"],4096));require(set(t)=={"id","secret"} and t["id"]==c["accountId"],"credential account")
        ref=private_read(c["refKey"],32);require(len(ref)==32,"reference key")
        client=PinnedJmap(c["hostname"],c["port"],c["peer"],c["ca"],t["id"],t["secret"])
        check_counts(client,j,account,c["boxes"])
        start=time.monotonic();n=total=bc=0
        for ids,size,deferred in batches(source,j,c):
            if deferred is not None:
                print("WINDOW_REACHED_INDEX_END",n,total,dict(deferred),flush=True);return
            if time.time()+120>=c["expires"] or time.monotonic()-start>=c["maxSeconds"] or bc>=c["maxBatches"]:
                print("WINDOW_PAUSED_SAFE",n,total,flush=True);return
            count,actual=send_new(j,source,ids,client,c["boxes"],c["custom"],ref)
            require(count==len(ids) and actual==size,"receipt total")
            n+=count;total+=actual;bc+=1
            check_counts(client,j,account,c["boxes"])
            print("WINDOW_VERIFIED",n,total,round(time.monotonic()-start,2),flush=True)
    finally:os.close(lock);j.close();source.db.close()
if __name__=="__main__":
    try:
        require(len(sys.argv)==2,"config required");main(sys.argv[1])
    except BaseException:
        print("WINDOW_STOPPED_RECONCILE",flush=True);sys.exit(1)
