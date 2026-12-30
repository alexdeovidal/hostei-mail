"""Isolated target-local archive import fixture (no ingress/production).
Only fabricated data under disposable GitHub Actions runtime. The policy and
ciphertext pins must come from an authenticated independent management plane;
this fixture does not authorize real data transfer or create production keys.
"""
import base64,hashlib,json,os,pathlib,re,sqlite3,ssl,stat,subprocess,tempfile,time
from types import SimpleNamespace
from jmap_stream_ci import Jmap,check
from scoped_key_ci import raw,method,create,session
from native_baseline_lab import canonical
from local_imap_append import configure_profile,connect,append,verify_uid,mailbox_paths
from receipt_v2 import key
from scoped_https_gateway_ci import docker

MAX_CIPHER=12*1024*1024
MAX_CLEAR=10*1024*1024
def sha(b):return hashlib.sha256(b).hexdigest()
def read_private(path,limit):
    fd=os.open(str(path),os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno());check(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077 and st.st_size<=limit,"private file")
        b=f.read(limit+1);check(len(b)==st.st_size,"private file changed")
    return b
def put(path,b):
    fd=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
def decrypt(path,pin,cert,priv,aid,boxes):
    cipher=read_private(path,MAX_CIPHER);check(sha(cipher)==pin,"archive pin")
    # Fixed bounded ciphertext with independently authenticated pin. GCM
    # additionally authenticates ciphertext itself; CBC does not. Never permit
    # an untrusted sender to supply the pin. Temporary fixture key only.
    r=subprocess.run(["openssl","cms","-decrypt","-binary","-inform","DER","-recip",str(cert),"-inkey",str(priv)],input=cipher,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30)
    check(r.returncode==0 and 0<len(r.stdout)<=MAX_CLEAR,"archive authentication")
    o=json.loads(r.stdout);check(canonical(o)==r.stdout and set(o)=={"schema","targetAccount","records"} and o["schema"]==1 and o["targetAccount"]==aid,"archive scope")
    check(type(o["records"]) is list and 0<len(o["records"])<=64,"record bound")
    rows=[];seen=set();total=0
    for row in o["records"]:
        check(type(row) is dict and set(row)=={"ref","sha256","size","mailboxId","keywords","receivedAt","wire"},"record shape")
        e={k:v for k,v in row.items() if k!="wire"};wire=base64.b64decode(row["wire"],validate=True)
        check(re.fullmatch("[0-9a-f]{64}",e["ref"]) and e["ref"] not in seen and e["mailboxId"] in boxes and type(e["size"]) is int and 0<e["size"]==len(wire)<=4*1024*1024 and sha(wire)==e["sha256"],"record pin")
        from local_imap_append import flags,internaldate
        flags(e["keywords"]);internaldate(e["receivedAt"])
        seen.add(e["ref"]);total+=len(wire);check(total<=6*1024*1024,"aggregate bound")
        rows.append((e,wire))
    return rows
def journal(path):
    fd=os.open(str(path),os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
    j=sqlite3.connect(str(path));j.execute("PRAGMA journal_mode=DELETE");j.execute("PRAGMA synchronous=FULL")
    j.execute("CREATE TABLE receipt (ref TEXT PRIMARY KEY, account TEXT NOT NULL, meta BLOB NOT NULL, state TEXT NOT NULL, uidvalidity TEXT, uid TEXT, receiptId TEXT UNIQUE)");j.commit()
    return j
class LocalImporter:
    def __init__(self,db,aid,boxes,imap,deadline):
        self.db=db;self.aid=aid;self.boxes=boxes;self.imap=imap;self.deadline=deadline
    def guard(self):check(time.time()<self.deadline,"expired")
    def apply(self,e,wire,interrupt=None):
        self.guard();check(sha(wire)==e["sha256"] and len(wire)==e["size"] and e["mailboxId"] in self.boxes,"message scope")
        ref=e["ref"];meta=canonical(e)
        prior=self.db.execute("SELECT account,meta,state FROM receipt WHERE ref=?",(ref,)).fetchone()
        if prior:
            check(prior==(self.aid,meta,"verified"),"pending/stale is validation-only")
            return "SKIP_VERIFIED"
        with self.db:self.db.execute("INSERT INTO receipt VALUES(?,?,?,'pending',NULL,NULL,NULL)",(ref,self.aid,meta))
        self.guard()
        uv,uid=append(self.imap,self.boxes[e["mailboxId"]],e,wire)
        if interrupt=="before_ack_journal":raise RuntimeError("synthetic lost ACK")
        receipt=key(self.aid,e["mailboxId"],uv,uid)
        with self.db:
            result=self.db.execute("UPDATE receipt SET uidvalidity=?,uid=?,receiptId=? WHERE ref=? AND state='pending'",(uv,uid,receipt,ref))
            check(result.rowcount==1,"ACK journal")
        if interrupt=="after_ack_journal":raise RuntimeError("synthetic before verify")
        return self.verify(ref)
    def verify(self,ref):
        # Only explicit UID ACK can yield verified; missing ACK can never
        # trigger a second APPEND or infer success from a collision-prone hash.
        self.guard();r=self.db.execute("SELECT account,meta,state,uidvalidity,uid,receiptId FROM receipt WHERE ref=?",(ref,)).fetchone()
        check(r is not None and r[0]==self.aid and all(r[3:]),"unknown ACK validation-only")
        e=json.loads(r[1]);check(r[5]==key(self.aid,e["mailboxId"],r[3],r[4]),"receipt UID binding")
        self.imap._fixture_selected=None
        check(verify_uid(self.imap,self.boxes[e["mailboxId"]],e,r[3],r[4]),"exact UID readback")
        with self.db:self.db.execute("UPDATE receipt SET state='verified' WHERE ref=?",(ref,))
        return "VERIFIED"
def fail(fn):
    try:fn()
    except Exception:return
    raise RuntimeError("unsafe operation accepted")
def main():
    check(os.getenv("GITHUB_ACTIONS")=="true" and os.geteuid()==0 and os.getenv("FIXTURE_INTERNAL_DELIVERY")=="true","synthetic-only")
    os.umask(0o077)
    check(docker("network","inspect","hostei-migration-net","--format","{{.Internal}}")=="true","private runtime")
    check(docker("inspect","hostei-migration-dest","--format","{{len .HostConfig.PortBindings}}")=="0","no exposed container ports")
    motor=docker("inspect","hostei-migration-dest","--format","{{.Id}}")
    peer=docker("inspect","hostei-migration-dest","--format",'{{(index .NetworkSettings.Networks "hostei-migration-net").IPAddress}}')
    source=docker("network","inspect","hostei-migration-net","--format","{{(index .IPAM.Config 0).Gateway}}")
    a=Jmap("alice@example.org");b=Jmap("bob@example.org");admin=raw("Basic YWRtaW46Ym9vdHN0cmFwLXNlY3JldA==");admin.api=a.api
    deadline=int(time.time())+180
    perms=("authenticate","imapAuthenticate","imapCapability","imapAppend","imapList","imapExamine","imapFetch","jmapMailboxGet","jmapEmailGet","jmapEmailQuery")
    kid,secret=create(admin,a.aid,source+"/32",180,perms)
    k2=None;imap=None
    try:
        cert=pathlib.Path(os.environ["FIXTURE_CERT"]);ca=pathlib.Path("/run/migration/imap-ca.pem");ca.parent.mkdir(mode=0o700,exist_ok=True);put(ca,cert.read_bytes())
        cfg={"protocol_version":2,"append_workers":4,"rate_budget":1500,"account_usernames":{a.aid:"alice@example.org"},"imap_host":"mail.example.org","backend_ip":peer,"imap_port":993,"imap_leaf_sha256":sha(ssl.PEM_cert_to_DER_cert(cert.read_text())),"expires":deadline}
        configure_profile(cfg)
        client=SimpleNamespace(auth="Bearer "+secret,aid=a.aid)
        # Test only existing loopback management relay and internal bridge;
        # no migration ingress, web gateway, public listener or firewall edit.
        token=session(raw(client.auth));check(token.aid==a.aid and b.aid not in token.session["accounts"],"account boundary")
        check(method(token,"Email/query",{"accountId":b.aid})[0]=="error","cross account")
        check(method(token,"x:Account/query",{})[0]=="error","admin")
        bad=method(token,"EmailSubmission/set",{"accountId":a.aid,"create":{"x":{"emailId":"invalid"}}})
        check(bad[0]=="error" or bool(bad[1].get("notCreated")),"send")
        boxes=mailbox_paths(a.call("Mailbox/get",{})["list"]);folder=[x["id"] for x in a.call("Mailbox/get",{})["list"] if x.get("role")=="inbox"][0]
        imap=connect(client,cfg)
        wire=b"Subject: synthetic identical\r\n\r\nlocal archive\r\n"
        entries=[]
        for n in range(4):
            entries.append({"ref":sha(str(n).encode()),"sha256":sha(wire),"size":len(wire),"mailboxId":folder,"keywords":{"$seen":True,"$flagged":True,"custom":True},"receivedAt":"2023-11-14T22:13:20Z","wire":base64.b64encode(wire).decode()})
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td);priv=p/"recipient.key";recip=p/"recipient.crt"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=fixture-recipient","-keyout",str(priv),"-out",str(recip)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            data=canonical({"schema":1,"targetAccount":a.aid,"records":entries})
            enc=subprocess.run(["openssl","cms","-encrypt","-binary","-aes-256-gcm","-outform","DER",str(recip)],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True).stdout
            path=p/"archive.der";put(path,enc);pin=sha(enc);badpath=p/"tampered.der";put(badpath,enc[:-1]+bytes([enc[-1]^1]))
            fail(lambda:decrypt(badpath,pin,recip,priv,a.aid,boxes))
            fail(lambda:decrypt(badpath,sha(enc[:-1]+bytes([enc[-1]^1])),recip,priv,a.aid,boxes))
            fail(lambda:decrypt(path,pin,recip,priv,b.aid,boxes))
            rows=decrypt(path,pin,recip,priv,a.aid,boxes)
            # Exact legacy source runtime emits CBC DER via stdin in isolated
            # container; no source plaintext or private key on disk. This CBC
            # compatibility case is safe only with independent exact SHA pin.
            legacy=subprocess.run(["docker","run","--rm","-i","--network","none","--read-only","--tmpfs","/tmp:rw,nosuid,nodev,size=16m","-v",str(recip)+":/recipient.crt:ro","hbox-local-cbc-legacy","openssl","cms","-encrypt","-binary","-aes256","-outform","DER","/recipient.crt"],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=True).stdout
            lp=p/"legacy.der";put(lp,legacy);lpin=sha(legacy)
            check(decrypt(lp,lpin,recip,priv,a.aid,boxes)==rows,"legacy CBC pinned exact payload")
            tampered=p/"legacy-tampered.der";put(tampered,legacy[:-1]+bytes([legacy[-1]^1]))
            fail(lambda:decrypt(tampered,lpin,recip,priv,a.aid,boxes))
            # Feed actual legacy ciphertext into target-local importer.
            rows=decrypt(lp,lpin,recip,priv,a.aid,boxes)
            db=journal(p/"journal.sqlite");imp=LocalImporter(db,a.aid,boxes,imap,deadline)
            check(imp.apply(*rows[0])=="VERIFIED" and imp.apply(*rows[1])=="VERIFIED","duplicates preserved")
            check(imp.apply(*rows[0])=="SKIP_VERIFIED","verified replay")
            fail(lambda:imp.apply(*rows[2],interrupt="after_ack_journal"))
            # Re-open persisted journal and reconcile exact stored UID only.
            db.close();db=sqlite3.connect(str(p/"journal.sqlite"));db.execute("PRAGMA synchronous=FULL");imp=LocalImporter(db,a.aid,boxes,imap,deadline)
            check(imp.verify(rows[2][0]["ref"])=="VERIFIED","ACK-readback recovery")
            fail(lambda:imp.apply(*rows[3],interrupt="before_ack_journal"))
            fail(lambda:imp.apply(*rows[3]));fail(lambda:imp.verify(rows[3][0]["ref"]))
            check(db.execute("SELECT count(*) FROM receipt WHERE state='verified'").fetchone()==(3,) and db.execute("SELECT count(*) FROM receipt WHERE state='pending' AND uid IS NULL").fetchone()==(1,),"ledger reconciliation")
            check(len(a.call("Email/query",{"filter":{"inMailbox":folder}})["ids"])==4 and not b.call("Email/query",{})["ids"],"exact multiplicity/no cross-account")
            db.close()
        imap.logout();imap=None
        out=method(admin,"x:ApiKey/set",{"accountId":a.aid,"destroy":[kid]});check(kid in out[1].get("destroyed",[]),"revoke")
        get=method(admin,"x:ApiKey/get",{"accountId":a.aid,"ids":[kid],"properties":["id"]})[1]
        check(get.get("list")==[] and get.get("notFound")==[kid],"independent revoke proof")
        fail(lambda:connect(client,cfg))
        check(docker("inspect","hostei-migration-dest","--format","{{.Id}}")==motor,"motor unchanged")
        print("PASS local-only exact hardened IMAP: CMS GCM and legacy CBC independently pinned archive/tamper, 4 messages exact multiplicity, 3 verified UID receipts, 1 lost ACK validation-only, replay denied, native key scope/revoke, no ingress",flush=True)
    finally:
        if imap is not None:
            try:imap.logout()
            except Exception:pass
        try:method(admin,"x:ApiKey/set",{"accountId":a.aid,"destroy":[kid]})
        except Exception:pass
        pathlib.Path("/run/migration/imap-ca.pem").unlink(missing_ok=True)
if __name__=="__main__":main()
