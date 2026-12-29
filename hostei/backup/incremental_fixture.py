"""Synthetic incremental archive contract; local fixture only.
No B2 endpoints, real credentials, source data or production executor.
"""
import datetime as dt
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import uuid
from contextlib import contextmanager

BLOCK=1024*1024
PAGE=1000
MAX=128*1024*1024
DAY=86400
class Blocked(Exception):pass
def require(ok,msg):
    if not ok:raise Blocked(msg)
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":")).encode()
def hexsha(x):return hashlib.sha256(canonical(x)).hexdigest()
def token(s):return isinstance(s,str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,120}",s) is not None
def hashfile(path):
    h=hashlib.sha256();n=0
    with open(path,"rb") as f:
        while chunk:=f.read(BLOCK):h.update(chunk);n+=len(chunk)
    return h.hexdigest(),n
def scope(tenant,context):
    require(token(tenant) and tenant.startswith("fixture-") and token(context),"nonfixture scope")
def identity(tenant,context,key,version,sha,size):
    return hexsha([tenant,context,key,version,sha,size])

class FixtureStore:
    """Test double with version rows and distinct capabilities. NOT actual Object Lock.
    Files are synthetic, immutable by adapter; external fixture tampering is tested.
    """
    def __init__(self,root):
        self.root=pathlib.Path(root);self.root.mkdir()
        self.db=sqlite3.connect(self.root/"store.sqlite")
        self.db.executescript("""
        CREATE TABLE objects(tenant TEXT,key TEXT,version TEXT PRIMARY KEY,sha TEXT,size INTEGER,mode TEXT,until INTEGER,path TEXT);
        CREATE TABLE current(tenant TEXT,key TEXT,version TEXT,PRIMARY KEY(tenant,key));
        """)
    def put(self,tenant,key,stream,retain=0,mode="NONE",expected=None):
        require(tenant.startswith("fixture-") and isinstance(key,str) and key,"invalid fixture scope/key")
        version=uuid.uuid4().hex;path=self.root/version
        n=0;h=hashlib.sha256()
        # Exclusive creation: no overwriting existing destination versions.
        with path.open("xb") as out:
            while chunk:=stream.read(BLOCK):
                n+=len(chunk);require(n<=MAX,"fixture max size exceeded")
                out.write(chunk);h.update(chunk)
            out.flush();os.fsync(out.fileno())
        sha=h.hexdigest()
        if expected is not None:require((sha,n)==expected,"source changed during copy")
        with self.db:
            self.db.execute("INSERT INTO objects VALUES(?,?,?,?,?,?,?,?)",(tenant,key,version,sha,n,mode,retain,str(path)))
            self.db.execute("INSERT INTO current VALUES(?,?,?) ON CONFLICT(tenant,key) DO UPDATE SET version=excluded.version",(tenant,key,version))
        return version
    def row(self,tenant,key,version):
        r=self.db.execute("SELECT sha,size,mode,until,path FROM objects WHERE tenant=? AND key=? AND version=?",(tenant,key,version)).fetchone()
        require(r is not None,"missing exact object version")
        return r
    def inventory(self,tenant,after="",limit=PAGE):
        require(1<=limit<=PAGE,"page bound")
        return self.db.execute("SELECT c.key,c.version,o.sha,o.size FROM current c JOIN objects o ON o.version=c.version WHERE c.tenant=? AND c.key>? ORDER BY c.key LIMIT ?",(tenant,after,limit)).fetchall()
    def extend(self,tenant,key,version,until):
        sha,n,mode,old,path=self.row(tenant,key,version)
        require(mode=="COMPLIANCE" and until>=old,"retention cannot shorten or change mode")
        with self.db:self.db.execute("UPDATE objects SET until=? WHERE tenant=? AND key=? AND version=?",(until,tenant,key,version))

class Reader:
    def __init__(self,store,tenant):
        require(tenant.startswith("fixture-"),"fixture-only")
        self.store=store;self.tenant=tenant
    def pages(self):
        last=""
        while True:
            rows=self.store.inventory(self.tenant,last)
            if not rows:return
            yield rows
            last=rows[-1][0]
    def inspect(self,key,version):
        sha,n,mode,until,path=self.store.row(self.tenant,key,version)
        require(hashfile(path)==(sha,n),"corrupted object bytes")
        return sha,n,mode,until
    @contextmanager
    def open(self,key,version):
        row=self.store.row(self.tenant,key,version)
        with open(row[-1],"rb") as f:yield f

class Writer:
    def __init__(self,store,tenant):self.store=store;self.tenant=tenant
    def put(self,key,stream,expected,retain):
        return self.store.put(self.tenant,key,stream,retain,"COMPLIANCE",expected)

class Retainer:
    # Separate retention role: write-only archive role must not get bypass.
    def __init__(self,store,tenant):self.store=store;self.tenant=tenant
    def extend(self,key,version,until):self.store.extend(self.tenant,key,version,until)

def inventory_digest(reader,db=None):
    h=hashlib.sha256();count=0;size=0
    for page in reader.pages():
        for key,ver,sha,n in page:
            require(key and token(ver) and re.fullmatch(r"[0-9a-f]{64}",sha) and 0<=n<=MAX,"invalid fixture inventory")
            h.update(canonical([key,ver,sha,n])+b"\n");count+=1;size+=n
            if db is not None:db.execute("INSERT INTO pending_source VALUES(?,?,?,?)",(key,ver,sha,n))
    return h.hexdigest(),count,size

class Archive:
    def __init__(self,dbpath,tenant,crypto,source,writer,recovery,retainer):
        scope(tenant,crypto)
        require(all(x.tenant==tenant for x in (source,writer,recovery,retainer)),"cross-tenant role mismatch")
        require(writer.store is recovery.store is retainer.store and source.store is not writer.store,"wrong store isolation")
        self.tenant=tenant;self.crypto=crypto;self.source=source;self.writer=writer;self.recovery=recovery;self.retainer=retainer
        self.db=sqlite3.connect(dbpath)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS pin(tenant TEXT,crypto TEXT);
        CREATE TABLE IF NOT EXISTS registry(identity TEXT PRIMARY KEY,dest_key TEXT,dest_version TEXT);
        CREATE TABLE IF NOT EXISTS pending_source(key TEXT PRIMARY KEY,version TEXT,sha TEXT,size INTEGER);
        CREATE TABLE IF NOT EXISTS checkpoints(id TEXT PRIMARY KEY,manifest_key TEXT,manifest_version TEXT,sha TEXT);
        """)
        rows=self.db.execute("SELECT tenant,crypto FROM pin").fetchall()
        require(rows in ([],[(tenant,crypto)]),"catalog scope mismatch")
        if not rows:
            with self.db:self.db.execute("INSERT INTO pin VALUES(?,?)",(tenant,crypto))
    def proof(self,key,version,sha,size,retain):
        got,n,mode,until=self.recovery.inspect(key,version)
        require((got,n)==(sha,size) and mode=="COMPLIANCE" and until>=retain,"retention or checksum proof failed")
    def immutable_put(self,key,file,sha,size,retain):
        v=self.writer.put(key,file,(sha,size),retain)
        self.proof(key,v,sha,size,retain)
        return v
    def checkpoint(self,checkpoint_id,checkpoint_time,workdir,fail_after=None):
        require(token(checkpoint_id) and isinstance(checkpoint_time,int) and checkpoint_time>0,"invalid checkpoint")
        require(self.db.execute("SELECT 1 FROM checkpoints WHERE id=?",(checkpoint_id,)).fetchone() is None,"checkpoint already committed")
        retain=checkpoint_time+30*DAY
        # Disk sqlite work index, no all-objects in-memory list.
        with self.db:
            self.db.execute("DELETE FROM pending_source") # local transient catalog only, no remote deletes
            snap=inventory_digest(self.source,self.db)
        result={"new":0,"reused":0,"objects":snap[1],"bytes":snap[2]}
        path=pathlib.Path(workdir)/("manifest-"+uuid.uuid4().hex+".jsonl")
        h=hashlib.sha256();size=0;last="";segment_index=0
        prefix="checkpoint/"+self.tenant+"/"+self.crypto+"/"+checkpoint_id
        with path.open("xb") as manifest:
            while True:
                rows=self.db.execute("SELECT key,version,sha,size FROM pending_source WHERE key>? ORDER BY key LIMIT ?",(last,PAGE)).fetchall()
                if not rows:break
                segment=pathlib.Path(workdir)/("segment-"+uuid.uuid4().hex+".jsonl")
                segment_hash=hashlib.sha256();segment_size=0
                with segment.open("xb") as part:
                    for key,version,sha,n in rows:
                        i=identity(self.tenant,self.crypto,key,version,sha,n)
                        # Source exact version is verified again, even on reuse.
                        require(self.source.inspect(key,version)[:2]==(sha,n),"source proof failed")
                        known=self.db.execute("SELECT dest_key,dest_version FROM registry WHERE identity=?",(i,)).fetchone()
                        if known:
                            dest,v=known
                            got,m,mode,until=self.recovery.inspect(dest,v)
                            require((got,m)==(sha,n) and mode=="COMPLIANCE" and until>=checkpoint_time,"expired or corrupt prior proof")
                            if until<retain:self.retainer.extend(dest,v,retain)
                            self.proof(dest,v,sha,n,retain)
                            result["reused"]+=1
                        else:
                            dest="archive/"+self.tenant+"/"+self.crypto+"/"+i
                            with self.source.open(key,version) as stream:v=self.immutable_put(dest,stream,sha,n,retain)
                            with self.db:self.db.execute("INSERT INTO registry VALUES(?,?,?)",(i,dest,v))
                            result["new"]+=1
                        line=canonical({"tenant":self.tenant,"crypto":self.crypto,"sourceKey":key,"sourceVersion":version,"sha256":sha,"size":n,"destKey":dest,"destVersion":v,"retainUntil":retain})+b"\n"
                        part.write(line);segment_hash.update(line);segment_size+=len(line)
                        require(fail_after is None or result["new"]+result["reused"]<fail_after,"simulated partial checkpoint")
                    part.flush();os.fsync(part.fileno())
                sk=prefix+"/segment-"+str(segment_index)+".jsonl"
                with segment.open("rb") as f:sv=self.immutable_put(sk,f,segment_hash.hexdigest(),segment_size,retain)
                index_line=canonical({"key":sk,"version":sv,"sha256":segment_hash.hexdigest(),"size":segment_size,"count":len(rows)})+b"\n"
                manifest.write(index_line);h.update(index_line);size+=len(index_line)
                segment.unlink() # local synthetic spool only
                segment_index+=1
                last=rows[-1][0]
            manifest.flush();os.fsync(manifest.fileno())
        require(inventory_digest(self.source)==snap,"source inventory changed")
        # Upload immutable segment index; complete marker last. Production additionally
        # needs the native metadata checkpoint and key envelopes.
        with path.open("rb") as f:mv=self.immutable_put(prefix+"/segment-index.jsonl",f,h.hexdigest(),size,retain)
        path.unlink() # local synthetic spool only
        require(inventory_digest(self.source)==snap,"source inventory changed before marker")
        marker=canonical({"tenant":self.tenant,"crypto":self.crypto,"id":checkpoint_id,"timestamp":checkpoint_time,
            "inventorySha":snap[0],"objects":snap[1],"bytes":snap[2],"manifest":{"key":prefix+"/segment-index.jsonl","version":mv,"sha256":h.hexdigest(),"size":size},"retention":retain,"state":"FIXTURE_BLOB_MAP_ONLY"})
        import io
        version=self.immutable_put(prefix+"/COMPLETE.json",io.BytesIO(marker),hashlib.sha256(marker).hexdigest(),len(marker),retain)
        with self.db:self.db.execute("INSERT INTO checkpoints VALUES(?,?,?,?)",(checkpoint_id,prefix+"/COMPLETE.json",version,hashlib.sha256(marker).hexdigest()))
        return result


def verify_checkpoint(recovery,tenant,crypto,marker_key,marker_version,marker_sha,now):
    """Independent read-only consumption: no registry/catalog access."""
    scope(tenant,crypto);require(recovery.tenant==tenant,"recovery scope mismatch")
    sha,n,mode,until=recovery.inspect(marker_key,marker_version)
    require(sha==marker_sha and n<=BLOCK and mode=="COMPLIANCE" and until>=now,"marker proof failed")
    with recovery.open(marker_key,marker_version) as f:m=json.load(f)
    require(m["tenant"]==tenant and m["crypto"]==crypto and m["state"]=="FIXTURE_BLOB_MAP_ONLY","marker namespace mismatch")
    retain=m["timestamp"]+30*DAY
    require(retain==m["retention"] and until>=retain and marker_key=="checkpoint/"+tenant+"/"+crypto+"/"+m["id"]+"/COMPLETE.json","marker policy mismatch")
    def read_verified(ref):
        got,size,mode,until=recovery.inspect(ref["key"],ref["version"])
        require((got,size)==(ref["sha256"],ref["size"]) and mode=="COMPLIANCE" and until>=max(now,retain),"manifest segment proof failed")
        return recovery.open(ref["key"],ref["version"])
    count=0;total=0;last="";digest=hashlib.sha256();segment=0
    prefix="checkpoint/"+tenant+"/"+crypto+"/"+m["id"]
    require(m["manifest"]["key"]==prefix+"/segment-index.jsonl","manifest namespace mismatch")
    with read_verified(m["manifest"]) as index:
        for entry in index:
            require(len(entry)<=BLOCK,"oversize index line")
            ref=json.loads(entry)
            require(ref["key"]==prefix+"/segment-"+str(segment)+".jsonl" and 1<=ref["count"]<=PAGE,"segment index mismatch")
            segment+=1;segment_count=0
            with read_verified(ref) as records:
                for line in records:
                    require(len(line)<=BLOCK,"oversize record")
                    r=json.loads(line)
                    require(r["tenant"]==tenant and r["crypto"]==crypto and r["sourceKey"]>last and r["retainUntil"]==retain,"scope/order/retention mismatch")
                    i=identity(tenant,crypto,r["sourceKey"],r["sourceVersion"],r["sha256"],r["size"])
                    require(r["destKey"]=="archive/"+tenant+"/"+crypto+"/"+i,"destination identity mismatch")
                    sha,n,mode,until=recovery.inspect(r["destKey"],r["destVersion"])
                    require((sha,n)==(r["sha256"],r["size"]) and mode=="COMPLIANCE" and until>=max(now,retain),"blob proof failed")
                    digest.update(canonical([r["sourceKey"],r["sourceVersion"],sha,n])+b"\n")
                    last=r["sourceKey"];count+=1;segment_count+=1;total+=n
            require(segment_count==ref["count"],"segment count mismatch")
    require((digest.hexdigest(),count,total)==(m["inventorySha"],m["objects"],m["bytes"]),"checkpoint inventory mismatch")
    return {"objects":count,"bytes":total,"state":"FIXTURE_VERIFIED"}
