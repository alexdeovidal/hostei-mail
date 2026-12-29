"""Bounded read-only indexed Maildir -> JMAP migration engine.
No production credentials, URLs or deployment. Fixture clients/adapters only;
a reviewed production wrapper must pin the root, domain, HTTPS peer and accounts.
"""
import datetime, hashlib, json, os, sqlite3, time
from source_stream_contract import BLOCK, LIMIT, open_path, verify_meta, require
from jmap_stream_ci import guard_path

class DigestReader:
    def __init__(self,f,size):
        self.f=f;self.remaining=size;self.sha=hashlib.sha256()
    def read(self,n):
        require(0<n<=BLOCK,"unbounded read")
        if not self.remaining:return b""
        b=self.f.read(min(n,self.remaining));require(bool(b),"source truncated")
        self.remaining-=len(b);self.sha.update(b)
        return b

def stamp(ns):
    return datetime.datetime.fromtimestamp(ns//1000000000,datetime.timezone.utc).isoformat().replace("+00:00","Z")

def keywords(name, custom):
    letters=name.partition(":2,")[2]
    std={"S":"$seen","R":"$answered","F":"$flagged","D":"$draft"}
    result={}
    for k in letters:
        if k in std:result[std[k]]=True
        elif k in ("T","P"):raise ValueError("deleted or passed flag requires explicit policy")
        elif k in custom:result[custom[k].lower()]=True
        else:raise ValueError("unknown Maildir flag")
    return result

def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS receipts(
      account TEXT NOT NULL, logical_folder TEXT NOT NULL, source_key TEXT NOT NULL,
      destination_id TEXT, size INTEGER NOT NULL, stamp INTEGER NOT NULL,
      sha TEXT, keywords TEXT NOT NULL, state TEXT NOT NULL,
      PRIMARY KEY(account,logical_folder,source_key))""")
    db.commit()

def upload(client,f,row):
    initial=os.fstat(f.fileno())
    require(verify_meta(initial,row),"source drift")
    digest=DigestReader(f,row[4])
    blob=json.loads(client.request("POST",client.upload,headers={"Content-Type":"message/rfc822"},stream=digest,length=row[4]))
    final=os.fstat(f.fileno())
    require(digest.remaining==0 and blob["size"]==row[4] and verify_meta(final,row) and initial.st_ctime_ns==final.st_ctime_ns,"source changed during upload")
    return blob["blobId"],digest.sha.hexdigest()

def process(db,source,rid,client,boxid,custom):
    row=source.row(rid);path,folder,key,state,size,mtime,*_=row
    account=path.split("/")[0]
    kw=keywords(path.split("/")[-1],custom)
    keykw=json.dumps(kw,sort_keys=True)
    previous=db.execute("SELECT destination_id,size,stamp,sha,keywords,state FROM receipts WHERE account=? AND logical_folder=? AND source_key=?",(account,folder,key)).fetchone()
    if previous:
        require(previous[5]=="verified" and previous[0] and previous[1:3]==(size,mtime),"uncertain or changed item: no blind retry")
        with open_path(source.root,path) as f:
            s=os.fstat(f.fileno());require(verify_meta(s,row),"source drift")
            reader=DigestReader(f,size)
            while reader.read(BLOCK):pass
            final=os.fstat(f.fileno())
            require(reader.sha.hexdigest()==previous[3] and verify_meta(final,row) and s.st_ctime_ns==final.st_ctime_ns,"source digest changed")
        if keykw!=previous[4]:
            answer=client.call("Email/set",{"update":{previous[0]:{"keywords":kw}}})
            require(previous[0] in (answer.get("updated") or {}),"flags rejected")
            verify(client,previous[0],boxid,size,previous[3],mtime,kw)
            with db:db.execute("UPDATE receipts SET keywords=? WHERE account=? AND logical_folder=? AND source_key=?",(keykw,account,folder,key))
            return "flags"
        verify(client,previous[0],boxid,size,previous[3],mtime,kw)
        return "same"
    with db:db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",(account,folder,key,None,size,mtime,None,keykw,"pending"))
    with open_path(source.root,path) as f:blob,sha=upload(client,f,row)
    with db:db.execute("UPDATE receipts SET sha=? WHERE account=? AND logical_folder=? AND source_key=?",(sha,account,folder,key))
    response=client.call("Email/import",{"emails":{"x":{"blobId":blob,"mailboxIds":{boxid:True},"keywords":kw,"receivedAt":stamp(mtime)}}})
    created=(response.get("created") or {}).get("x");require(created is not None,"import rejected: pending stays pending")
    mid=created["id"]
    with db:db.execute("UPDATE receipts SET destination_id=? WHERE account=? AND logical_folder=? AND source_key=?",(mid,account,folder,key))
    verify(client,mid,boxid,size,sha,mtime,kw)
    with db:db.execute("UPDATE receipts SET state='verified' WHERE account=? AND logical_folder=? AND source_key=?",(account,folder,key))
    return "new"

def verify(client,mid,boxid,size,sha,ns,kw):
    e=client.get(mid)
    require(e["mailboxIds"]=={boxid:True},"mailbox mismatch")
    filtered={k.lower():v for k,v in e["keywords"].items() if k.lower() not in ("$hasattachment","$hasnoattachment")}
    require(filtered==kw and e["receivedAt"]==stamp(ns),"flags/date mismatch")
    url=client.session["downloadUrl"].replace("{accountId}",client.aid).replace("{blobId}",e["blobId"]).replace("{name}","message.eml").replace("{type}","message%2Frfc822")
    # The client owns transport pinning and streaming. No redirects allowed.
    n,h=client.digest_download(url)
    require(n==size and h==sha,"MIME readback mismatch")

def batch(db,source,clients,boxes,custom,cursor=0,limit=25,bytes_limit=256*1024*1024):
    require(1<=limit<=250 and bytes_limit<=1024*1024*1024,"batch limit")
    count={};total=0;last=cursor;start=time.monotonic()
    for record in source.page(cursor,limit)["records"]:
        if total+record["size"]>bytes_limit:break
        row=source.row(record["id"]);account=row[0].split("/")[0]
        require(account in clients and row[1] in boxes,"mailbox mapping missing")
        client=clients[account];boxid=boxes[row[1]]
        outcome=process(db,source,record["id"],client,boxid,custom.get(row[1],{}))
        count[outcome]=count.get(outcome,0)+1
        total+=record["size"];last=record["id"]
    return {"counts":count,"bytes":total,"cursor":last,"seconds":round(time.monotonic()-start,3)}
