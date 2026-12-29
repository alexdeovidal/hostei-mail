"""Synthetic fixture for a forced-command read-only Maildir transfer protocol.
Not installed in production. No SSH keys, CWP SQL credentials or customer data.
"""
import hashlib,json,os,pathlib,re,sqlite3,stat,sys
from contextlib import contextmanager

BLOCK=1024*1024
LIMIT=128*1024*1024
MAX_PAGE=250
class Denied(Exception):pass
def require(ok,msg):
    if not ok:raise Denied(msg)
def component(x):
    require(isinstance(x,str) and x not in ("",".","..") and "/" not in x and "\x00" not in x,"invalid path")
    return x
def line(obj):return json.dumps(obj,separators=(",",":"),ensure_ascii=False).encode()+b"\n"
def verify_meta(s,row):
    return stat.S_ISREG(s.st_mode) and s.st_size==row[4] and s.st_mtime_ns==row[5] and s.st_ino==row[6] and s.st_dev==row[7]
@contextmanager
def open_path(root,path):
    parts=path.split("/")
    require(len(parts)>=3,"invalid path depth")
    fds=[os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)]
    try:
        for name in parts[:-1]:
            fds.append(os.open(component(name),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fds[-1]))
        fd=os.open(component(parts[-1]),os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW,dir_fd=fds[-1])
        with os.fdopen(fd,"rb") as f:yield f
    finally:
        for fd in reversed(fds):os.close(fd)

class Source:
    def __init__(self,root,index,domain,accounts):
        # Explicit synthetic guard. A future production wrapper must read
        # fixed root-owned config without accepting user argv or environment.
        require(domain.endswith(".example"),"fixture-only domain")
        self.root=pathlib.Path(root);self.accounts=set(accounts)
        require(self.accounts and all(re.fullmatch(r"[a-z0-9_.+-]+",a) for a in self.accounts),"invalid account whitelist")
        require(self.root.is_dir() and not self.root.is_symlink(),"fixture root invalid")
        self.db=sqlite3.connect(pathlib.Path(index).resolve().as_uri()+"?mode=ro",uri=True)
        row=self.db.execute("SELECT domain,status FROM checkpoint").fetchall()
        require(row==[(domain,"INVENTORIED_ONLY")],"checkpoint pin mismatch")
    def row(self,id):
        require(type(id)==int and id>0,"invalid record id")
        row=self.db.execute("SELECT relative_path,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device FROM source_index WHERE rowid=?",(id,)).fetchone()
        require(row is not None,"unknown record")
        return self.validate(row)
    def validate(self,row):
        path,folder,key,state,size,mtime,inode,dev=row
        parts=path.split("/")
        require(len(parts)>=3 and parts[0] in self.accounts and all(component(p) for p in parts),"record outside account scope")
        require("/".join(parts[:-2])==folder and parts[-2]==state and state in ("new","cur"),"folder or storage state mismatch")
        require(parts[-1].partition(":2,")[0]==key and 0<=size<=LIMIT,"identity or item size mismatch")
        return row
    def page(self,cursor,limit):
        require(type(cursor)==int and cursor>=0 and type(limit)==int and 1<=limit<=MAX_PAGE,"invalid cursor/limit")
        results=[]
        rows=self.db.execute("SELECT rowid,relative_path,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device FROM source_index WHERE rowid>? ORDER BY rowid LIMIT ?",(cursor,limit)).fetchall()
        for id,*row in rows:
            self.validate(row)
            results.append({"id":id,"folder":row[1],"key":row[2],"state":row[3],"size":row[4],"mtimeNs":row[5],"flags":row[0].split("/")[-1].partition(":2,")[2]})
        return {"records":results,"cursor":results[-1]["id"] if results else cursor}
    def serve(self,inp,out):
        # Persistent SSH stream concept: fixed JSON operations; no shell, no path,
        # no SQL strings, no arbitrary files; stdout protocol not logs.
        while True:
            raw=inp.readline(4097)
            if not raw:return
            if len(raw)>4096:out.write(line({"error":"request_too_large"}));out.flush();return
            try:
                req=json.loads(raw)
                require(isinstance(req,dict),"invalid request")
                if req=={"op":"stop"}:out.write(line({"ok":True}));out.flush();return
                if set(req)=={"op","cursor","limit"} and req["op"]=="page":
                    out.write(line(self.page(req["cursor"],req["limit"])));out.flush();continue
                require(set(req)=={"op","id"} and req["op"]=="read","unsupported operation")
                row=self.row(req["id"])
                with open_path(self.root,row[0]) as f:
                    s=os.fstat(f.fileno())
                    require(verify_meta(s,row),"source drift")
                    out.write(line({"size":s.st_size,"id":req["id"]}));out.flush()
                    # Never transmit more than pinned bytes. If source is shortened
                    # during read, close stream (no final proof; destination must abort).
                    remaining=s.st_size;h=hashlib.sha256()
                    while remaining:
                        data=f.read(min(remaining,BLOCK))
                        if not data:return
                        out.write(data);h.update(data);remaining-=len(data)
                    final=os.fstat(f.fileno())
                    out.write(line({"sha256":h.hexdigest(),"ok":verify_meta(final,row) and final.st_ctime_ns==s.st_ctime_ns}));out.flush()
            except (Denied,ValueError,TypeError,KeyError,OSError,sqlite3.Error):
                # Fixed error code, no secret, path, subject or other account data.
                out.write(line({"error":"rejected"}));out.flush()
                return

def read_record(stream,write):
    """Destination consumer stages one item only, never complete mailbox.
    Use encrypted tempfile on actual deployment or stream upload blob before import.
    A raw JMAP upload is not an imported email until final proof validated.
    """
    first=stream.readline(4097);require(len(first)<=4096,"bad header")
    h=json.loads(first);require(set(h)=={"size","id"} and type(h["size"])==int and 0<=h["size"]<=LIMIT,"bad record header")
    remaining=h["size"];sha=hashlib.sha256()
    while remaining:
        b=stream.read(min(remaining,BLOCK));require(bool(b),"truncated body")
        write(b);sha.update(b);remaining-=len(b)
    tail=stream.readline(4097);require(len(tail)<=4096,"bad trailer")
    t=json.loads(tail);require(t=={"sha256":sha.hexdigest(),"ok":True},"source proof failed")
    return h["id"],h["size"],sha.hexdigest()
