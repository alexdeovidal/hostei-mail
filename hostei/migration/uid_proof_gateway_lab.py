"""Synthetic candidate: exact scoped TLS /uid-proof; no new ingress/account methods.
Activation requires independently approved immutable target policy. No live CLI.
"""
import hashlib,json,os,stat,sqlite3,threading,time,secrets,re
from native_baseline_lab import canonical,digest,is_sha,jid,readback_expected
from target_uid_readback_lab import attest,prior_pin
import local_imap_append as imap

MAX_REQUEST=65536
MAX_ROWS=64
MAX_BYTES=64*1024*1024
MAX_NONCES=1024
def need(x):
    if not x:raise ValueError("uid proof rejected")
def unique(pairs):
    d={}
    for k,v in pairs:need(k not in d);d[k]=v
    return d

def policy_read(cfg,path="/run/migration-native-proof/policy.json"):
    d=os.path.dirname(path)
    ds=os.lstat(d);need(stat.S_ISDIR(ds.st_mode) and ds.st_uid==0 and not ds.st_mode&0o022 and os.statvfs(d).f_flag&os.ST_RDONLY)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno());need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and stat.S_IMODE(s.st_mode)==0o444 and s.st_nlink==1 and 0<s.st_size<=MAX_REQUEST)
        raw=f.read(MAX_REQUEST+1);need(len(raw)==s.st_size)
    p=json.loads(raw,object_pairs_hook=unique);need(canonical(p)==raw)
    return validate_policy(cfg,p)
def validate_policy(cfg,p):
    need(type(p) is dict and set(p)=={"schema","windowId","configSha256","expiresAt","accounts"} and p["schema"]==1 and isinstance(p["windowId"],str) and re.fullmatch(r"[A-Za-z0-9_-]{16,128}",p["windowId"]) and p["configSha256"]==digest(cfg) and type(p["expiresAt"]) is int and p["expiresAt"]==cfg["expires"] and time.time()<p["expiresAt"])
    need(type(p["accounts"]) is dict and set(p["accounts"])==set(cfg["accounts"]) and len(p["accounts"])==2)
    for aid,x in p["accounts"].items():
        need(jid(aid) and type(x) is dict and set(x)=={"nativeSpecSha256","priorReceiptIds","priorReceiptIdsSha256"} and is_sha(x["nativeSpecSha256"]) and type(x["priorReceiptIds"]) is list and len(x["priorReceiptIds"])<=MAX_ROWS and len(set(x["priorReceiptIds"]))==len(x["priorReceiptIds"]) and x["priorReceiptIdsSha256"]==prior_pin(aid,x["priorReceiptIds"]))
    return p

class ProofService:
    def __init__(self,cfg,policy,health,db_open,verify_factory):
        self.cfg=cfg;self.policy=validate_policy(cfg,policy);self.health=health
        self.db_open=db_open;self.verify_factory=verify_factory;self.lock=threading.Lock();self.nonces=set()
    def handle(self,client,raw):
        need(type(raw) is bytes and 0<len(raw)<=MAX_REQUEST and client.aid in self.policy["accounts"])
        q=json.loads(raw,object_pairs_hook=unique);need(canonical(q)==raw)
        p=self.policy["accounts"][client.aid]
        fields={"schema","windowId","targetAccount","nonce","issuedAt","expiresAt","nativeSpecSha256","priorReceiptIdsSha256","receiptSetSha256","rows"}
        need(type(q) is dict and set(q)==fields and q["schema"]==1 and q["windowId"]==self.policy["windowId"] and q["targetAccount"]==client.aid and q["nativeSpecSha256"]==p["nativeSpecSha256"] and q["priorReceiptIdsSha256"]==p["priorReceiptIdsSha256"])
        now=time.time();need(isinstance(q["nonce"],str) and re.fullmatch(r"[a-f0-9]{32}",q["nonce"]) and type(q["issuedAt"]) is int and type(q["expiresAt"]) is int and q["issuedAt"]<=now<q["expiresAt"]<=min(q["issuedAt"]+60,self.policy["expiresAt"]))
        rows=q["rows"];need(type(rows) is list and len(rows)<=MAX_ROWS and all(type(x) is dict and type(x.get("size")) is int and 0<x["size"]<=50_000_000 for x in rows) and sum(x["size"] for x in rows)<=MAX_BYTES and digest(rows)==q["receiptSetSha256"])
        with self.lock:
            ident=(client.aid,q["nonce"]);need(ident not in self.nonces and len(self.nonces)<MAX_NONCES)
            self.nonces.add(ident)
        stop=time.monotonic()+min(60,q["expiresAt"]-time.time())
        def health():
            need(time.time()<q["expiresAt"] and time.monotonic()<stop)
            return self.health() is True
        need(health())
        db=self.db_open()
        try:
            with self.verify_factory(client) as verify_one:
                proof=attest(db,client.aid,rows,p["priorReceiptIds"],p["priorReceiptIdsSha256"],verify_one,health,stop)
        finally:db.close()
        need(health())
        return {"schema":1,"windowId":q["windowId"],"targetAccount":client.aid,"nonce":q["nonce"],"requestSha256":hashlib.sha256(raw).hexdigest(),"issuedAt":int(time.time()),"expiresAt":q["expiresAt"],"proof":proof}

def production_service(cfg,health):
    from contextlib import contextmanager
    def db_open():
        c=sqlite3.connect("file:/run/migration-ledger/receipts.sqlite?mode=ro",uri=True,timeout=5)
        c.execute("PRAGMA query_only=ON");return c
    @contextmanager
    def verifier(client):
        paths=imap.mailbox_paths(client.call("Mailbox/get",{})["list"]);i=imap.connect(client,cfg)
        try:
            def verify_one(row):
                need(row["mailboxId"] in paths)
                return imap.verify_uid(i,paths[row["mailboxId"]],row,row["uidvalidity"],row["uid"])
            yield verify_one
        finally:
            try:i.logout()
            except Exception:pass
    return ProofService(cfg,policy_read(cfg),health,db_open,verifier)

class TLSReadback:
    """Caller MUST use existing approved LeafPinnedV2 client, same peer/account."""
    def __init__(self,client,scope):
        self.client=client;self.scope=dict(scope)
        need(set(scope)=={"windowId","targetAccount","nativeSpecSha256","priorReceiptIdsSha256","expiresAt"} and scope["targetAccount"]==client.aid and is_sha(scope["nativeSpecSha256"]) and is_sha(scope["priorReceiptIdsSha256"]))
    def __call__(self,rows):
        now=int(time.time());q={"schema":1,**self.scope,"nonce":secrets.token_hex(16),"issuedAt":now,"expiresAt":min(now+60,self.scope["expiresAt"]),"receiptSetSha256":digest(rows),"rows":rows}
        b=canonical(q);need(len(b)<=MAX_REQUEST and len(rows)<=MAX_ROWS and sum(x["size"] for x in rows)<=MAX_BYTES and now<q["expiresAt"])
        raw=self.client.request("POST","/uid-proof",b,{"Content-Type":"application/json"})
        need(len(raw)<=MAX_REQUEST);r=json.loads(raw,object_pairs_hook=unique)
        need(type(r) is dict and set(r)=={"schema","windowId","targetAccount","nonce","requestSha256","issuedAt","expiresAt","proof"} and r["schema"]==1 and all(r[k]==q[k] for k in ("windowId","targetAccount","nonce","expiresAt")) and r["requestSha256"]==hashlib.sha256(b).hexdigest() and type(r["issuedAt"]) is int and q["issuedAt"]<=r["issuedAt"]<=time.time()<r["expiresAt"] and r["proof"]==readback_expected(q["targetAccount"],rows))
        return r["proof"]
