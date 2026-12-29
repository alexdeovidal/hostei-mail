"""Local IMAP APPEND transport for a temporary authenticated migration envelope.
Synthetic CI only until verified and approved. Never opens public IMAP or uses master
credentials. A single account token authenticates both JMAP readback and IMAP TLS.
"""
import base64,datetime,imaplib,socket,ssl,re,time,hashlib,threading,collections
def require(v):
    if not v:raise ValueError("local IMAP migration rejected")
def modified_utf7(name):
    # RFC3501 modified UTF-7, independent of process locale.
    result=[];buf=[]
    def flush():
        if buf:
            result.append("&"+base64.b64encode("".join(buf).encode("utf-16be")).decode().rstrip("=").replace("/",",")+"-");buf.clear()
    for ch in name:
        if 0x20<=ord(ch)<=0x7e:
            flush();result.append("&-" if ch=="&" else ch)
        else:buf.append(ch)
    flush();return "".join(result)
def mailbox_paths(mailboxes):
    rows={e["id"]:e for e in mailboxes}
    require(len(rows)==len(mailboxes));out={}
    def path(k,seen):
        require(k in rows and k not in seen and len(seen)<128)
        e=rows[k];name=e["name"];require(type(name)==str and name and "/" not in name and not any(ord(x)<32 or ord(x)==127 for x in name))
        root="INBOX" if e.get("role")=="inbox" and e.get("parentId") is None else name
        return (path(e["parentId"],seen|{k})+"/" if e.get("parentId") else "")+root
    for k in rows:out[k]=modified_utf7(path(k,set()))
    require(len(set(out.values()))==len(out));return out
def flags(keywords):
    mapping={"$seen":"\\Seen","$answered":"\\Answered","$flagged":"\\Flagged","$draft":"\\Draft"}
    f=[]
    for k,v in keywords.items():
        require(v is True and len(k)<=128)
        if k in mapping:f.append(mapping[k])
        else:
            require(k.isascii() and re.fullmatch(r"[A-Za-z0-9_.$+&!#^~-]+",k) is not None and k not in ("$hasattachment","$hasnoattachment"))
            f.append(k)
    return "("+" ".join(f)+")"
def internaldate(dt):
    d=datetime.datetime.strptime(dt,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return '"%02d-%s-%04d %02d:%02d:%02d +0000"'%(d.day,("Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec")[d.month-1],d.year,d.hour,d.minute,d.second)
class BoundedLiteral:
    def __init__(self,data):self.data=data;self.n=0
    def __len__(self):return len(self.data)
    def chunks(self):
        while self.n<len(self.data):
            b=memoryview(self.data)[self.n:self.n+1024*1024];self.n+=len(b);yield b
class PinnedImap(imaplib.IMAP4_SSL):
    def __init__(self,host,peer,port,context,leaf_sha256):
        self.peer=peer;self.leaf_sha256=leaf_sha256;super().__init__(host,port,ssl_context=context,timeout=90)
    def _create_socket(self,timeout):
        sock=socket.create_connection((self.peer,self.port),timeout)
        try:
            tls=self.ssl_context.wrap_socket(sock,server_hostname=self.host)
            require(hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()==self.leaf_sha256)
            return tls
        except BaseException:sock.close();raise
    def send(self,data):
        if isinstance(data,BoundedLiteral):
            for b in data.chunks():super().send(b)
        else:super().send(data)
_profile=None
def configure_profile(cfg):
    global _profile
    require(_profile is None and cfg.get('protocol_version')==2 and cfg.get('append_workers') in (4,8))
    require(type(cfg.get('rate_budget'))==int and 1<=cfg['rate_budget']<=1500)
    _profile=dict(cfg)
_rate_lock=threading.Lock()
_rate_windows={}
def fixture_rate_wait(aid,expires,cost=1):
    # Lab default verified from Stalwart config: 2000 requests/60s.
    # Reserve at most 1500/60s, including approximate authentication/list/
    # logout overhead; never use unlimitedRequests or modify server limits.
    if not fixture_uidreadback():return
    require(1<=cost<=8)
    while True:
        now=time.monotonic()
        with _rate_lock:
            q=_rate_windows.setdefault(aid,collections.deque())
            while q and q[0]<=now-60:q.popleft()
            if len(q)+cost<=(_profile['rate_budget'] if _profile is not None else 1500):
                q.extend([now]*cost);return
            wait=max(.05,q[0]+60-now+.05)
        require(time.time()+wait+10<expires)
        time.sleep(wait)
def connect(client,cfg):
    auth=client.auth;require(auth.startswith("Bearer API_"))
    name=cfg["account_usernames"][client.aid];require(re.fullmatch(r"[A-Za-z0-9_.+@-]+",name) is not None and "@" in name)
    ctx=ssl.create_default_context(cafile="/run/migration/imap-ca.pem")
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    require(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED)
    require(re.fullmatch(r"[a-f0-9]{64}",cfg["imap_leaf_sha256"]))
    fixture_rate_wait(client.aid,cfg['expires'],5)
    i=PinnedImap(cfg["imap_host"],cfg["backend_ip"],cfg["imap_port"],ctx,cfg["imap_leaf_sha256"])
    i._fixture_aid=client.aid;i._fixture_expires=cfg['expires']
    try:
        require("AUTH=XOAUTH2" in i.capabilities)
        require(i.authenticate("XOAUTH2",lambda _:("user="+name+"\x01auth=Bearer "+auth[7:]+"\x01\x01").encode())[0]=="OK")
        if fixture_multiappend():
            t,caps=i.capability();require(t=="OK" and caps and isinstance(caps[-1],bytes))
            i.capabilities=tuple(caps[-1].decode("ascii").upper().split())
            require("MULTIAPPEND" in i.capabilities and "UIDPLUS" in i.capabilities)
            for cap in i.capabilities:
                if cap.startswith("SAVELIMIT="):require(int(cap.split("=")[1])>=8)
        # Delimiter is established by server; no guessing alternate paths.
        t,rows=i.list('""','""');require(t=="OK" and len(rows)==1 and re.search(rb'\) "/" ',rows[0]))
        return i
    except BaseException:
        try:i.logout()
        except Exception:pass
        raise
def append(i,path,e,data):
    require(0<len(data)<=50_000_000)
    fixture_rate_wait(i._fixture_aid,i._fixture_expires)
    lit=BoundedLiteral(data);i.literal=lit
    try:t,_=i._simple_command("APPEND",i._quote(path),flags(e["keywords"]),internaldate(e["receivedAt"]))
    finally:i.literal=None
    # Intentionally bypass IMAP4.append's newline conversion, not server checks.
    require(t=="OK" and lit.n==len(data))
    val=i.response("APPENDUID")[1];require(len(val)==1 and val[0] is not None)
    m=re.fullmatch(rb"(\d+) (\d+)",val[0]);require(m is not None)
    return m.group(1).decode(),m.group(2).decode()
def fixture_multiappend():
    import os
    return os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true" and os.getenv("HOSTEI_FIXTURE_MULTIAPPEND")=="true"
def uid_list(value,count):
    # RFC 4315 UID-set must be finite, strictly increasing within each range,
    # exact cardinality; never expand an unbounded claimed range.
    m=re.fullmatch(rb"(\d+) (\d+(?::\d+)?(?:,\d+(?::\d+)?)*)",value)
    require(m is not None)
    ids=[]
    for token in m.group(2).split(b","):
        a,*end=token.split(b":");a=int(a);b=int(end[0]) if end else a
        require(0<a<=b<=4294967295 and b-a+1<=count-len(ids))
        ids.extend(range(a,b+1))
    require(len(ids)==count and len(set(ids))==count and int(m.group(1))>0)
    return [(m.group(1).decode(),str(uid)) for uid in ids]
def multiappend(i,path,entries,payload):
    require(fixture_multiappend() and "MULTIAPPEND" in i.capabilities and 1<=len(entries)==len(payload)<=8)
    if len(entries)==1:return [append(i,path,entries[0],payload[0])]
    require(sum(map(len,payload))<=8*1024*1024 and all(0<len(x)<=50_000_000 for x in payload))
    # Synchronizing literals; no ordinary IMAP commands, quota or TLS changes.
    # NO/BAD/disconnect stays pending. Never assume failure was atomic.
    fixture_rate_wait(i._fixture_aid,i._fixture_expires)
    tag=i._new_tag()
    for j,(entry,data) in enumerate(zip(entries,payload)):
        prefix=tag+b" APPEND "+i._quote(path).encode("ascii") if j==0 else b""
        header=(flags(entry["keywords"])+" "+internaldate(entry["receivedAt"])+" {"+str(len(data))+"}").encode("ascii")
        i.send(prefix+b" "+header+b"\r\n")
        while True:
            got=i._get_response()
            require(i.tagged_commands[tag] is None)
            if got is None:break
        literal=BoundedLiteral(data);i.send(literal);require(literal.n==len(data))
    i.send(b"\r\n")
    typ,_=i._command_complete("APPEND",tag)
    require(typ=="OK")
    val=i.response("APPENDUID")[1];require(len(val)==1 and val[0] is not None)
    return uid_list(val[0],len(entries))
def state(client):
    return client.call("Email/get",{"ids":[],"properties":["id"]})["state"]
def created(client,before,n):
    # A change page can include thread-driven updated records. Do not ignore
    # created IDs on later pages; cap traversal and disallow destruction.
    result=client.call("Email/changes",{"sinceState":before,"maxChanges":max(16,n*2)})
    if not fixture_tuning():
        require(not result.get("hasMoreChanges") and not result.get("destroyed") and len(result["created"])==n and len(set(result["created"]))==n)
        return result["created"]
    ids=[];loops=0;seen={before}
    while True:
        require(not result.get("destroyed"))
        ids.extend(result["created"]);loops+=1
        print("SYNTHETIC_CHANGE_PAGE",n,len(result["created"]),len(result.get("updated",[])),bool(result.get("hasMoreChanges")),flush=True)
        require(len(ids)<=n and len(set(ids))==len(ids) and loops<=16)
        if not result.get("hasMoreChanges"):break
        cursor=result["newState"];require(cursor not in seen);seen.add(cursor)
        result=client.call("Email/changes",{"sinceState":cursor,"maxChanges":max(16,n*2)})
    require(len(ids)==n)
    return ids
def fixture_tuning():
    import os
    return os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true"
def fixture_workers(cfg):
    # Experimental tuning ONLY for synthetic container; production stays four.
    import os
    if _profile is not None:return _profile["append_workers"]
    if os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":
        value=int(os.getenv("HOSTEI_FIXTURE_WORKERS","4"))
        require(value in (4,8));return value
    return 4
def match_created(client,entries,ids):
    # Create a multiset of exact wire hash, semantic metadata, and distinct ID.
    # Identical MIME copies remain distinct; select deterministic IDs only within
    # fully identical metadata/hash buckets. No relying on UID/JMAP ID arithmetic.
    result=client.call("Email/get",{"ids":ids,"properties":["id","blobId","mailboxIds","keywords","receivedAt","size"]})
    require(not result.get("notFound") and len(result["list"])==len(ids))
    from collections import defaultdict
    found=defaultdict(list)
    def sig(size,sha,box,kw,date):
        return (size,sha,box,tuple(sorted(kw.items())),date)
    # Each digest streams independently, with no shared HTTP socket or MIME buffer.
    from concurrent.futures import ThreadPoolExecutor
    rows=result["list"]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for row,(n,h) in zip(rows,pool.map(lambda row:client.digest(row["blobId"]),rows)):
            require(n==row["size"])
            require(len(row["mailboxIds"])==1 and all(row["mailboxIds"].values()))
            kw={k.lower():v for k,v in row["keywords"].items() if k.lower() not in ("$hasattachment","$hasnoattachment")}
            found[sig(n,h,next(iter(row["mailboxIds"])),kw,row["receivedAt"])].append(row["id"])
    out=[]
    for e in entries:
        key=sig(e["size"],e["sha256"],e["mailboxId"],e["keywords"],e["receivedAt"])
        require(found[key]);found[key].sort();out.append(found[key].pop(0))
    require(all(not x for x in found.values()) and len(set(out))==len(out))
    return out

def fixture_uidreadback():
    import os
    return _profile is not None or (os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true" and os.getenv("HOSTEI_FIXTURE_UIDREADBACK")=="true")
def stable_receipt(account,mailbox,uidv,uid):
    import json
    return "imap_"+hashlib.sha256(json.dumps([account,mailbox,uidv,uid],separators=(",",":")).encode()).hexdigest()
def verify_uid(i,path,e,uidv,uid):
    return verify_uids(i,path,[(e,uidv,uid)])
def verify_uids(i,path,records,refresh=True):
    from gateway_memory import readback_reservation
    with readback_reservation(sum(e["size"] for e,_,_ in records)):
        return _verify_uids_inner(i,path,records,refresh)

def _verify_uids_inner(i,path,records,refresh=True):
    # EXAMINE + bounded UID FETCH set; preserves flags and cuts command count.
    require(fixture_uidreadback() and 1<=len(records)<=8)
    uidvs={v for _,v,_ in records};require(len(uidvs)==1)
    uidv=next(iter(uidvs));require(uidv.isdigit())
    expected={u:e for e,_,u in records}
    require(len(expected)==len(records) and all(u.isdigit() for u in expected))
    require(len(records)==1 or sum(e["size"] for e,_,_ in records)<=8*1024*1024)
    if getattr(i,"_fixture_selected",None)!=(path,uidv):
        fixture_rate_wait(i._fixture_aid,i._fixture_expires)
        t,answer=i.select(i._quote(path),readonly=True)
        if t!="OK" and os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":print("SYNTHETIC_EXAMINE_FAILURE",t,answer,flush=True)
        require(t=="OK")
        values=i.response("UIDVALIDITY")[1]
        require(len(values)==1 and values[0]==uidv.encode())
        i._fixture_selected=(path,uidv)
    fixture_rate_wait(i._fixture_aid,i._fixture_expires)
    t,rows=i.uid("FETCH",",".join(expected),"(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[])")
    if t!="OK" and os.getenv("HOSTEI_SYNTHETIC_FIXTURE")=="true":print("SYNTHETIC_FETCH_FAILURE",t,flush=True)
    require(t=="OK")
    literals=[]
    for row in rows:
        if isinstance(row,tuple):
            require(len(row)==2 and isinstance(row[0],bytes) and isinstance(row[1],bytes))
            literals.append([row[0],row[1]])
        elif isinstance(row,bytes):
            require(literals and len(row)<=4096);literals[-1][0]+=b" "+row
        else:require(row is None)
    if len(literals)!=len(records) and refresh:
        # Selected mailbox view may be stale after concurrent APPEND. Refresh
        # only the read-only view once and repeat the exact UID fetch, never APPEND.
        i._fixture_selected=None
        return _verify_uids_inner(i,path,records,refresh=False)
    require(len(literals)==len(records))
    found=set()
    for h,data in literals:
        u=re.search(rb"(?:^|[ (])UID (\d+)(?:[ )]|$)",h)
        sz=re.search(rb"(?:^|[ (])RFC822\.SIZE (\d+)(?:[ )]|$)",h)
        dt=re.search(rb'INTERNALDATE "([^"]+)"',h)
        require(u and sz and dt)
        uid=u.group(1).decode();require(uid in expected and uid not in found);found.add(uid)
        e=expected[uid];require(len(data)==int(sz.group(1))==e["size"] and hashlib.sha256(data).hexdigest()==e["sha256"])
        stamp=datetime.datetime.strptime(dt.group(1).decode("ascii").strip(),"%d-%b-%Y %H:%M:%S %z").astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        require(stamp==e["receivedAt"])
        mapping={"\\seen":"$seen","\\answered":"$answered","\\flagged":"$flagged","\\draft":"$draft"}
        kws={}
        for raw in imaplib.ParseFlags(h):
            k=raw.decode("ascii").lower()
            if k in ("\\recent","$hasattachment","$hasnoattachment"):continue
            require(k in mapping or not k.startswith("\\"))
            kws[mapping.get(k,k)]=True
        require(kws==e["keywords"])
    require(found==set(expected))
    return True
