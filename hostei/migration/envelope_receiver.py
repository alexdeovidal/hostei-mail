"""Experimental bounded envelope migration receiver, synthetic CI only until approved.
No archive path, extraction, compression, credentials or plaintext persistent files.
One authenticated account, ≤128 records/64 MiB per batch. Engine receives bounded local TLS IMAP APPEND and JMAP readback.
"""
import datetime,hashlib,http.client,io,json,os,re,sqlite3,struct,time,urllib.parse
import local_imap_append as imap
from contextlib import closing
BASE=1024*1024
MAX_ITEMS=128
MAX_MIME=50_000_000
MAX_TOTAL=64*BASE
MAX_MANIFEST=256*1024
CAP=["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"]
ID=r"[A-Za-z0-9_-]{1,128}"
HEX=r"[a-f0-9]{64}"
def require(x):
    if not x:raise ValueError("envelope rejected")
def unique(pairs):
    out={}
    for k,v in pairs:
        require(k not in out);out[k]=v
    return out
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True)
def exact(stream,n):
    require(0<=n<=MAX_TOTAL)
    # Preallocate exactly once. Avoid repeated bytearray realloc/arena
    # fragmentation under thousands of dual-lane envelopes.
    d=bytearray(n);offset=0
    while offset<n:
        b=stream.read(min(BASE,n-offset));require(b and len(b)<=n-offset)
        d[offset:offset+len(b)]=b;offset+=len(b)
    return d
def parse(stream,length,allowed_account,before_payload=None):
    require(4<length<=4+MAX_MANIFEST+MAX_TOTAL)
    mlen=struct.unpack(">I",exact(stream,4))[0];require(0<mlen<=MAX_MANIFEST)
    m=json.loads(exact(stream,mlen),object_pairs_hook=unique)
    require(set(m)=={"version","accountId","records"} and m["version"]==(2 if imap.fixture_uidreadback() else 1) and m["accountId"]==allowed_account)
    rec=m["records"];require(type(rec)==list and 1<=len(rec)<=MAX_ITEMS)
    refs=set();total=0
    for e in rec:
        require(type(e)==dict and set(e)=={"ref","sha256","size","mailboxId","keywords","receivedAt"})
        require(re.fullmatch(HEX,e["ref"]) and e["ref"] not in refs and re.fullmatch(HEX,e["sha256"]));refs.add(e["ref"])
        require(type(e["size"])==int and 0<e["size"]<=MAX_MIME and re.fullmatch(ID,e["mailboxId"]))
        require(type(e["keywords"])==dict and len(e["keywords"])<=128)
        for k,v in e["keywords"].items():require(type(k)==str and 0<len(k)<=128 and k==k.lower() and v is True and k not in ("$hasattachment","$hasnoattachment"))
        require(type(e["receivedAt"])==str and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",e["receivedAt"]))
        datetime.datetime.strptime(e["receivedAt"],"%Y-%m-%dT%H:%M:%SZ")
        total+=e["size"]
    require(total<=MAX_TOTAL and length==4+mlen+total)
    # Manifest count and complete bounded length are validated; no MIME body
    # has been read or engine operation issued at this point.
    if before_payload is not None:before_payload(len(rec))
    payload=[]
    for e in rec:
        data=exact(stream,e["size"]);require(hashlib.sha256(data).hexdigest()==e["sha256"]);payload.append(data)
    return rec,payload
def schema(db):
    db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE IF NOT EXISTS envelope (account TEXT NOT NULL, ref TEXT NOT NULL, meta TEXT NOT NULL, destination TEXT, state TEXT NOT NULL, PRIMARY KEY(account,ref))")
    db.execute("CREATE TABLE IF NOT EXISTS imap_receipt (account TEXT NOT NULL, ref TEXT NOT NULL, before_state TEXT NOT NULL, uidvalidity TEXT, uid TEXT, PRIMARY KEY(account,ref))")
def verify(client,entry,mid):
    e=client.call("Email/get",{"ids":[mid],"properties":["id","blobId","mailboxIds","keywords","receivedAt"]})
    require(not e.get("notFound") and len(e["list"])==1 and e["list"][0]["id"]==mid);row=e["list"][0]
    flags={k.lower():v for k,v in row["keywords"].items() if k.lower() not in ("$hasattachment","$hasnoattachment")}
    require(row["mailboxIds"]=={entry["mailboxId"]:True} and flags==entry["keywords"] and row["receivedAt"]==entry["receivedAt"])
    n,h=client.digest(row["blobId"]);require(n==entry["size"] and h==entry["sha256"])
def receive(stream,length,client,db,before_payload=None,before_append=None):
    # Account ID comes from the authenticated live session, never the body.
    rec,payload=parse(stream,length,client.aid,before_payload)
    boxes=imap.mailbox_paths(client.call("Mailbox/get",{})["list"])
    require(all(e["mailboxId"] in boxes for e in rec))
    if before_append is not None:before_append()
    schema(db);prior={};new=[]
    # Atomic durable reservation before touching engine.
    with db:
        db.execute("BEGIN IMMEDIATE")
        for i,e in enumerate(rec):
            row=db.execute("SELECT meta,destination,state FROM envelope WHERE account=? AND ref=?",(client.aid,e["ref"])).fetchone()
            if row:
                require(row[0]==canonical(e) and row[1] and row[2]=="verified")
                prior[i]=row[1]
            else:
                db.execute("INSERT INTO envelope VALUES(?,?,?,NULL,'pending')",(client.aid,e["ref"],canonical(e)));new.append(i)
    results={}
    for i,mid in prior.items():
        if imap.fixture_uidreadback():
            row=db.execute("SELECT uidvalidity,uid FROM imap_receipt WHERE account=? AND ref=?",(client.aid,rec[i]["ref"])).fetchone()
            require(row and all(row) and mid==imap.stable_receipt(client.aid,rec[i]["mailboxId"],*row))
            session=imap.connect(client,client.cfg)
            try:imap.verify_uid(session,boxes[rec[i]["mailboxId"]],rec[i],*row)
            finally:session.logout()
        else:verify(client,rec[i],mid)
        results[i]=mid
        payload[i]=None # prior replay never needs the MIME after SHA validation
    if new:
        # At most four distinct authenticated IMAP sessions in ONE account.
        # Account-level exclusive envelope lock remains held throughout.
        from concurrent.futures import ThreadPoolExecutor,as_completed
        sessions=[]
        try:
            for _ in range(min(imap.fixture_workers(client.cfg),len(new))):sessions.append(imap.connect(client,client.cfg))
            with ThreadPoolExecutor(max_workers=len(sessions)) as pool:
                group_size=64 if imap.fixture_workers(client.cfg)==8 or imap.fixture_multiappend() else 16
                for start in range(0,len(new),group_size):
                    group=new[start:start+group_size];before='fixture-uid' if imap.fixture_uidreadback() else imap.state(client)
                    with db:
                        for j in group:db.execute("INSERT INTO imap_receipt VALUES(?,?,?,NULL,NULL)",(client.aid,rec[j]["ref"],before))
                    if imap.fixture_multiappend():
                        from collections import defaultdict
                        buckets=defaultdict(list)
                        for j in group:buckets[rec[j]["mailboxId"]].append(j)
                        tasks=[]
                        for js in buckets.values():
                            sub=[];size=0
                            for j in js:
                                if sub and (len(sub)>=8 or size+len(payload[j])>8*1024*1024):
                                    tasks.append(sub);sub=[];size=0
                                sub.append(j);size+=len(payload[j])
                            if sub:tasks.append(sub)
                    else:tasks=[[j] for j in group]
                    def run_task(session,js):
                        path=boxes[rec[js[0]]["mailboxId"]]
                        if len(js)==1:return [imap.append(session,path,rec[js[0]],payload[js[0]])]
                        return imap.multiappend(session,path,[rec[j] for j in js],[payload[j] for j in js])
                    for offset in range(0,len(tasks),len(sessions)):
                        window=tasks[offset:offset+len(sessions)]
                        require(time.time()<client.cfg.get("work_until",client.cfg["expires"]))
                        futures={pool.submit(run_task,sessions[n],js):js for n,js in enumerate(window)}
                        failure=None
                        for f in as_completed(futures):
                            js=futures[f]
                            try:
                                receipts=f.result();require(len(receipts)==len(js))
                            except BaseException as e:failure=e;continue
                            with db:
                                for j,(uidv,uid) in zip(js,receipts):
                                    db.execute("UPDATE imap_receipt SET uidvalidity=?,uid=? WHERE account=? AND ref=?",(uidv,uid,client.aid,rec[j]["ref"]))
                            # Release MIME only after the exact APPENDUID is
                            # durable; readback compares immutable metadata.
                            for j in js:payload[j]=None
                        # Never append a further window if any acknowledgement ambiguous.
                        if failure is not None:raise failure
                    if imap.fixture_uidreadback():
                        mapped=[]
                        for j in group:
                            row=db.execute("SELECT uidvalidity,uid FROM imap_receipt WHERE account=? AND ref=?",(client.aid,rec[j]["ref"])).fetchone()
                            require(row and all(row));mapped.append(imap.stable_receipt(client.aid,rec[j]["mailboxId"],*row))
                        from collections import defaultdict
                        bucket=defaultdict(list)
                        for j in group:
                            uidv,uid=db.execute("SELECT uidvalidity,uid FROM imap_receipt WHERE account=? AND ref=?",(client.aid,rec[j]["ref"])).fetchone()
                            bucket[(rec[j]["mailboxId"],uidv)].append((rec[j],uidv,uid))
                        tasks=[]
                        for (box,_),items in bucket.items():
                            sub=[];size=0
                            for item in items:
                                if sub and (len(sub)>=8 or size+item[0]["size"]>8*1024*1024):
                                    tasks.append((box,sub));sub=[];size=0
                                sub.append(item);size+=item[0]["size"]
                            if sub:tasks.append((box,sub))
                        def readback(session,js):
                            for box,records in js:imap.verify_uids(session,boxes[box],records)
                        # Four read-only sessions maximum; each fetch set stays bounded.
                        readers=min(4,len(sessions),len(tasks))
                        checks=[pool.submit(readback,sessions[n],tasks[n::readers]) for n in range(readers)]
                        for f in checks:f.result()
                    else:mapped=imap.match_created(client,[rec[j] for j in group],imap.created(client,before,len(group)))
                    with db:
                        for j,mid in zip(group,mapped):
                            db.execute("UPDATE envelope SET destination=?,state='verified' WHERE account=? AND ref=?",(mid,client.aid,rec[j]["ref"]))
                            results[j]=mid
        finally:
            for i in sessions:
                try:i.logout()
                except Exception:pass
    require(len(results)==len(rec) and len(set(results.values()))==len(rec))
    out=[]
    for i,e in enumerate(rec):
        row={"ref":e["ref"],"destinationId":results[i],"sha256":e["sha256"],"size":e["size"]}
        if imap.fixture_uidreadback():
            uidv,uid=db.execute("SELECT uidvalidity,uid FROM imap_receipt WHERE account=? AND ref=?",(client.aid,e["ref"])).fetchone()
            require(all(x and x.isdigit() and 0<int(x)<=4294967295 for x in (uidv,uid)))
            require(row["destinationId"]==imap.stable_receipt(client.aid,e["mailboxId"],uidv,uid))
            row.update({"receiptType":"imap-uid-v2","mailboxId":e["mailboxId"],"uidvalidity":uidv,"uid":uid})
        out.append(row)
    return out

class LocalJmap:
    """Backend peer is set by trusted gateway config. No admin/master credentials."""
    def __init__(self,cfg,auth):
        self.cfg=cfg;self.auth=auth
        require(re.fullmatch(r"Bearer API_[A-Za-z0-9_-]+",auth))
        s=json.loads(self.request("GET","/jmap/session"))
        self.aid=s["primaryAccounts"][CAP[1]]
        require(self.aid in cfg["accounts"] and set(s["accounts"])=={self.aid})
        u=urllib.parse.urlsplit(s["uploadUrl"].replace("{accountId}",self.aid));require(u.path.rstrip("/")=="/jmap/upload/"+self.aid and not u.query);self.upload_path=u.path
        self.download_template=s["downloadUrl"]
        self.max_upload=s["capabilities"][CAP[0]]["maxSizeUpload"]
    def request(self,method,path,body=None,typ=None,digest=False):
        c=http.client.HTTPConnection(self.cfg["backend_ip"],self.cfg["backend_port"],timeout=90)
        try:
            h={"Host":self.cfg["backend_host"],"Authorization":self.auth,"Connection":"close"}
            if typ:h["Content-Type"]=typ
            if body is not None:h["Content-Length"]=str(len(body))
            c.request(method,path,body=body,headers=h)
            r=c.getresponse()
            if not 200<=r.status<300:
                if os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":print("SYNTHETIC_BACKEND_STATUS",r.status,r.getheader("Retry-After"),r.read(1024),flush=True)
                raise ValueError("backend HTTP "+str(r.status))
            if digest:
                n=0;sha=hashlib.sha256()
                while True:
                    b=r.read(BASE)
                    if not b:break
                    n+=len(b);require(n<=MAX_MIME);sha.update(b)
                return n,sha.hexdigest()
            b=r.read(4*BASE+1);require(len(b)<=4*BASE);return b
        finally:c.close()
    def call(self,name,args):
        require(name in ("Email/get","Email/changes","Mailbox/get"))
        req={"using":CAP,"methodCalls":[[name,{"accountId":self.aid,**args},"c"]]}
        r=json.loads(self.request("POST","/jmap/",canonical(req).encode(),"application/json"))
        a=r["methodResponses"][0];require(a[0]==name and a[2]=="c");return a[1]
    def upload(self,data):
        require(0<len(data)<=min(self.max_upload,MAX_MIME))
        return json.loads(self.request("POST",self.upload_path,data,"message/rfc822"))
    def digest(self,blob):
        require(re.fullmatch(ID,blob))
        url=self.download_template.replace("{accountId}",self.aid).replace("{blobId}",blob).replace("{name}","message.eml").replace("{type}","message%2Frfc822")
        p=urllib.parse.urlsplit(url);require(p.path=="/jmap/download/"+self.aid+"/"+blob+"/message.eml" and p.query in ("","type=message%2Frfc822","accept=message%2Frfc822"))
        return self.request("GET",p.path+("?" + p.query if p.query else ""),digest=True)
