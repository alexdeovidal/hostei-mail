"""Synthetic-only signed request/reply file protocol for target UID readback.
No network implementation or live CLI. Existing separately authorized encrypted
management relay is mandatory; no new public gateway endpoint or credential.
"""
import base64,hashlib,json,os,re,secrets,stat,subprocess,tempfile,time
from source_stream_contract import require
from native_baseline_lab import canonical,digest,is_sha,jid,readback_expected,MAX_RECEIPTS
from target_uid_readback_lab import attest,prior_pin

CAP=4*1024*1024

def private_dir(p):
    require(os.path.isabs(p) and os.path.realpath(p)==p,"private path")
    s=os.lstat(p);require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,"private directory")

def read_private(p,cap=CAP):
    private_dir(os.path.dirname(p));fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=cap,"private file")
        with os.fdopen(fd,"rb",closefd=False) as f:b=f.read(cap+1)
        t=os.fstat(fd);require(len(b)==s.st_size and (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(t.st_dev,t.st_ino,t.st_size,t.st_mtime_ns,t.st_ctime_ns),"private file drift")
        return b
    finally:os.close(fd)

def write_exclusive(p,data):
    private_dir(os.path.dirname(p));require(isinstance(data,bytes) and 0<len(data)<=CAP,"protected payload")
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f:f.write(data);f.flush();os.fsync(f.fileno())
    d=os.open(os.path.dirname(p),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(d)
    finally:os.close(d)

def parse(raw):
    x=json.loads(raw);require(type(x) is dict and canonical(x)==raw,"canonical payload");return x

def scopecheck(s):
    require(type(s) is dict and set(s)=={"schema","windowId","targetAccount","nativeSpecSha256","priorReceiptIdsSha256","expiresAt"} and s["schema"]==1 and isinstance(s["windowId"],str) and re.fullmatch(r"[A-Za-z0-9_-]{16,128}",s["windowId"]) and jid(s["targetAccount"]) and is_sha(s["nativeSpecSha256"]) and is_sha(s["priorReceiptIdsSha256"]) and type(s["expiresAt"]) is int and time.time()<s["expiresAt"],"readback scope")

def sign(payload,key):
    # Root-private key stays on target, never passed through argv/stdout.
    read_private(key,65536)
    f=os.open(key,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        r=subprocess.run(["/usr/bin/openssl","dgst","-sha256","-sign","/proc/self/fd/"+str(f)],input=canonical(payload),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,pass_fds=(f,),timeout=15)
        require(r.returncode==0 and 256<=len(r.stdout)<=1024,"target signature")
        return base64.b64encode(r.stdout).decode("ascii")
    finally:os.close(f)

def verify(payload,signature,key,pin):
    raw=read_private(key,65536);require(is_sha(pin) and hashlib.sha256(raw).hexdigest()==pin and b"BEGIN PUBLIC KEY" in raw and b"PRIVATE KEY" not in raw,"target signer pin")
    sig=base64.b64decode(signature.encode("ascii"),validate=True)
    require(256<=len(sig)<=1024 and base64.b64encode(sig).decode("ascii")==signature,"signature encoding")
    # Pinned public key bytes and signature only; no secret temp file. Reopen
    # exact bytes through anonymous private files to avoid path substitution.
    with tempfile.TemporaryFile() as pub,tempfile.TemporaryFile() as s:
        pub.write(raw);pub.seek(0);s.write(sig);s.seek(0)
        r=subprocess.run(["/usr/bin/openssl","dgst","-sha256","-verify","/proc/self/fd/"+str(pub.fileno()),"-signature","/proc/self/fd/"+str(s.fileno())],input=canonical(payload),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,pass_fds=(pub.fileno(),s.fileno()),timeout=15)
        require(r.returncode==0,"target signature rejected")

def requestcheck(q,s):
    scopecheck(s)
    require(type(q) is dict and set(q)=={"schema","windowId","targetAccount","nativeSpecSha256","priorReceiptIdsSha256","nonce","issuedAt","expiresAt","receiptSetSha256","rows"} and q["schema"]==1 and all(q[k]==s[k] for k in ("windowId","targetAccount","nativeSpecSha256","priorReceiptIdsSha256")),"request scope")
    require(isinstance(q["nonce"],str) and re.fullmatch(r"[a-f0-9]{32}",q["nonce"]) and type(q["issuedAt"]) is int and type(q["expiresAt"]) is int and q["issuedAt"]<=time.time()<q["expiresAt"]<=min(s["expiresAt"],q["issuedAt"]+60),"request deadline")
    require(type(q["rows"]) is list and len(q["rows"])<=MAX_RECEIPTS and digest(q["rows"])==q["receiptSetSha256"],"request receipt pin")

def respond(request_path,request_sha,response_path,scope,prior_ids,db,verify_one,health,deadline,signing_key):
    """Target-local responder; expected request_sha arrives via independently
    authenticated encrypted approved management relay, not request self-assertion.
    No arbitrary network destination or user-provided server credential.
    """
    raw=read_private(request_path);require(is_sha(request_sha) and hashlib.sha256(raw).hexdigest()==request_sha,"authenticated request pin")
    q=parse(raw);requestcheck(q,scope)
    require(prior_pin(scope["targetAccount"],prior_ids)==scope["priorReceiptIdsSha256"],"prior identity pin")
    require(os.path.basename(response_path)==q["nonce"]+".response.json","response filename pin")
    # Local exact scoped UID verification and gateway evidence.
    proof=attest(db,scope["targetAccount"],q["rows"],prior_ids,scope["priorReceiptIdsSha256"],verify_one,health,deadline)
    requestcheck(q,scope)
    p={"schema":1,"windowId":q["windowId"],"targetAccount":q["targetAccount"],"nonce":q["nonce"],"requestSha256":request_sha,"issuedAt":int(time.time()),"expiresAt":q["expiresAt"],"proof":proof}
    write_exclusive(response_path,canonical({"payload":p,"signature":sign(p,signing_key)}))

class FileReadback:
    """Source callback. Existing authenticated encrypted relay consumes request
    path/hash and delivers signed response via root-only dir. No relay fallback
    to HTTP/B2/SSH; absent/late/replayed evidence fails closed.
    """
    def __init__(self,scope,request_dir,response_dir,public_key,public_pin,health,deadline,relay=None):
        scopecheck(scope);private_dir(request_dir);private_dir(response_dir)
        require(request_dir!=response_dir and is_sha(public_pin) and callable(health) and (relay is None or callable(relay)),"readback paths")
        self.scope=dict(scope);self.req=request_dir;self.resp=response_dir;self.pub=public_key;self.pin=public_pin
        self.health=health;self.deadline=deadline;self.relay=relay
    def guard(self):
        scopecheck(self.scope);require(time.monotonic()<self.deadline and self.health() is True,"readback deadline/health")
    def __call__(self,rows):
        self.guard()
        now=int(time.time());nonce=secrets.token_hex(16)
        q={**self.scope,"nonce":nonce,"issuedAt":now,"expiresAt":min(now+60,self.scope["expiresAt"]),"receiptSetSha256":digest(rows),"rows":rows}
        requestcheck(q,self.scope)
        path=os.path.join(self.req,nonce+".request.json");answer=os.path.join(self.resp,nonce+".response.json")
        raw=canonical(q);h=hashlib.sha256(raw).hexdigest();write_exclusive(path,raw)
        if self.relay:self.relay(path,h,answer)
        stop=min(self.deadline,time.monotonic()+45)
        while not os.path.lexists(answer):
            self.guard();require(time.monotonic()<stop and time.time()<q["expiresAt"],"readback response unavailable")
            time.sleep(.1)
        self.guard();require(time.monotonic()<stop,"readback response expired")
        r=parse(read_private(answer));require(set(r)=={"payload","signature"},"response shape")
        p=r["payload"];require(type(p) is dict and set(p)=={"schema","windowId","targetAccount","nonce","requestSha256","issuedAt","expiresAt","proof"},"response fields")
        verify(p,r["signature"],self.pub,self.pin)
        requestcheck(q,self.scope)
        require(p["schema"]==1 and p["windowId"]==q["windowId"] and p["targetAccount"]==q["targetAccount"] and p["nonce"]==nonce and p["requestSha256"]==h and p["expiresAt"]==q["expiresAt"] and type(p["issuedAt"]) is int and q["issuedAt"]<=p["issuedAt"]<=time.time()<p["expiresAt"] and p["proof"]==readback_expected(q["targetAccount"],rows),"signed response mismatch")
        return p["proof"]
