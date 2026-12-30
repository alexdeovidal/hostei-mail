"""Synthetic Maildir archive lab: bounded CMS+EtM shards, no source plaintext spool.
Library only: do not call against client data before independent operational review.
Python 3.6 stdlib; OpenSSL exact OAEP/SHA256/MGF1+AES256-CBC required, no fallback.
"""
import base64
import contextlib
import hashlib
import hmac
import json
import os
import sqlite3
import stat
import struct
import subprocess
import threading
import urllib.parse

MIB=1024*1024
CHUNK=MIB
MIN_SHARD=64*MIB
MAX_SHARD=256*MIB
MAX_RECORDS=8192
MAX_PATHS=2000000
MAX_HEADER=65536
MAGIC=b"HMAIL-RAW-ETM-1\n"
ALG="CMS-AES256-CBC-RSA-OAEP-SHA256-MGF1-SHA256+HMAC-SHA256"
OAEP=["-pkeyopt","rsa_padding_mode:oaep","-pkeyopt","rsa_oaep_md:sha256","-pkeyopt","rsa_mgf1_md:sha256"]
CMSOAEP=["-keyopt","rsa_padding_mode:oaep","-keyopt","rsa_oaep_md:sha256","-keyopt","rsa_mgf1_md:sha256"]
FIELDS=("path","kind","dev","ino","size","mtime","ctime","mode","uid","gid","nlink")
TABLE="SELECT "+",".join(FIELDS)+" FROM inventory"
OPEN_DIR=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
OPEN_FILE=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK

class Stop(Exception):
    pass

def check(x,category):
    if not x:raise Stop(category)

def canon(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")

def hex64(s):
    return isinstance(s,str) and len(s)==64 and all(c in "0123456789abcdef" for c in s)

def b64(x):return base64.b64encode(x).decode("ascii")
def unb64(x):
    try:r=base64.b64decode(x.encode("ascii"),validate=True)
    except Exception:raise Stop("base64")
    check(b64(r)==x,"base64_noncanonical")
    return r

def parts(p,root=False):
    check(isinstance(p,bytes) and len(p)<=8192 and b"\0" not in p,"path")
    if p==b"" and root:return []
    a=p.split(b"/")
    check(a and all(0<len(x)<=255 and x not in (b".",b"..") for x in a),"path")
    return a

def rootfd(path):
    check(os.path.isabs(path) and os.path.normpath(path)==path and path!="/","absolute_root")
    fd=os.open("/",OPEN_DIR)
    try:
        for x in os.fsencode(path).split(b"/")[1:]:
            new=os.open(x,OPEN_DIR,dir_fd=fd)
            os.close(fd);fd=new
        return fd
    except BaseException:
        os.close(fd);raise

def private_dir(path):
    fd=rootfd(path)
    try:
        s=os.fstat(fd)
        check(s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,"private_dir")
    finally:os.close(fd)

def syncdir(path):
    fd=rootfd(path)
    try:os.fsync(fd)
    finally:os.close(fd)

def file_sig(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink,stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid)

def row(path,s):
    kind="d" if stat.S_ISDIR(s.st_mode) else "f" if stat.S_ISREG(s.st_mode) else "other"
    check(kind!="other" and not(s.st_mode&(stat.S_ISUID|stat.S_ISGID|stat.S_ISVTX)),"unsupported_type_or_mode")
    # Do not silently ignore a hardlink: its other path may be out of scope.
    check(kind!="f" or s.st_nlink==1,"hardlink_scope_unproven")
    return (path,kind,s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid,s.st_nlink)

def record(r):
    d=dict(zip(FIELDS,r));d["path"]=b64(d["path"]);return d

def decode_record(data):
    try:d=json.loads(data.decode("ascii"))
    except Exception:raise Stop("record_json")
    check(type(d) is dict and set(d)==set(FIELDS) and canon(d)==data,"record_fields")
    d["path"]=unb64(d["path"]);parts(d["path"],root=True)
    check(d["kind"] in ("d","f") and (d["path"] or d["kind"]=="d"),"record_kind")
    check(all(type(d[k]) is int and 0<=d[k]<=2**63-1 for k in FIELDS[2:]),"record_value")
    check(d["mode"]<=0o777 and (d["kind"]!="f" or d["nlink"]==1),"mode_nlink")
    return tuple(d[k] for k in FIELDS)

def walk(fd):
    dev=os.fstat(fd).st_dev
    def rec(d,p,depth):
        check(depth<=64,"depth")
        before=os.fstat(d)
        check(before.st_dev==dev,"mount")
        yield row(p,before)
        # /proc/self/fd resolves the already-open descriptor, never a user path.
        # scandir iterator avoids retaining an entire directory listing; SQLite sorts.
        with os.scandir(os.fsencode("/proc/self/fd/"+str(d))) as names:
            for entry in names:
                n=entry.name;q=p+b"/"+n if p else n;parts(q)
                s=os.stat(n,dir_fd=d,follow_symlinks=False)
                check(s.st_dev==dev,"mount")
                if stat.S_ISDIR(s.st_mode):
                    x=os.open(n,OPEN_DIR,dir_fd=d)
                    try:
                        check(file_sig(os.fstat(x))==file_sig(s),"directory_race")
                        for v in rec(x,q,depth+1):yield v
                        check(file_sig(os.stat(n,dir_fd=d,follow_symlinks=False))==file_sig(s),"directory_replaced")
                    finally:os.close(x)
                else:yield row(q,s)
        check(file_sig(os.fstat(d))==file_sig(before),"directory_changed")
    count=0
    for r in rec(fd,b"",0):
        count+=1;check(count<=MAX_PATHS,"count");yield r

def digest_rows(rows):
    h=hashlib.sha256();count=0
    for r in rows:
        h.update(canon(record(r))+b"\n");count+=1
    return h.hexdigest(),count

def newdb(path):
    private_dir(os.path.dirname(path))
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
    db=sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=DELETE");db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE inventory(path BLOB PRIMARY KEY,kind TEXT NOT NULL,dev INTEGER,ino INTEGER,size INTEGER,mtime INTEGER,ctime INTEGER,mode INTEGER,uid INTEGER,gid INTEGER,nlink INTEGER)")
    db.execute("CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT)")
    return db

def snapshot(source,index):
    fd=rootfd(source);db=newdb(index)
    try:
        count=0
        with db:
            for r in walk(fd):
                count+=1;check(count<=MAX_PATHS,"count")
                db.execute("INSERT INTO inventory VALUES(?,?,?,?,?,?,?,?,?,?,?)",r)
            identity,n=digest_rows(db.execute(TABLE+" ORDER BY path"))
            check(n==count,"index_count")
            db.execute("INSERT INTO meta VALUES('snapshot',?)",(identity,))
        return identity,n
    finally:
        db.close();os.close(fd);syncdir(os.path.dirname(index))

@contextlib.contextmanager
def ro_index(path,identity):
    check(hex64(identity),"snapshot_pin")
    private_dir(os.path.dirname(path))
    s=os.lstat(path)
    check(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1,"index_mode")
    uri="file:"+urllib.parse.quote(path,safe="/")+"?mode=ro"
    db=sqlite3.connect(uri,uri=True)
    try:
        check(db.execute("PRAGMA quick_check").fetchall()==[("ok",)],"index_integrity")
        check(db.execute("SELECT v FROM meta WHERE k='snapshot'").fetchall()==[(identity,)],"index_pin")
        check(digest_rows(db.execute(TABLE+" ORDER BY path"))[0]==identity,"index_identity")
        yield db
        check(file_sig(os.lstat(path))==file_sig(s),"index_changed")
    finally:db.close()

def verify_source(fd,db):
    n=0
    for r in walk(fd):
        n+=1
        check(db.execute(TABLE+" WHERE path=?",(r[0],)).fetchone()==r,"source_snapshot_changed")
    check(n==db.execute("SELECT count(*) FROM inventory").fetchone()[0],"source_count_changed")

@contextlib.contextmanager
def parentfd(root,p):
    a=parts(p);fd=os.dup(root);dev=os.fstat(root).st_dev
    try:
        for x in a[:-1]:
            n=os.open(x,OPEN_DIR,dir_fd=fd)
            os.close(fd);fd=n
            check(os.fstat(fd).st_dev==dev,"mount")
        yield fd,a[-1]
    finally:os.close(fd)

def check_source_row(root,r):
    if not r[0]:
        check(row(b"",os.fstat(root))==r,"root_changed")
        return
    with parentfd(root,r[0]) as (fd,n):
        check(row(r[0],os.stat(n,dir_fd=fd,follow_symlinks=False))==r,"source_changed")

def exact_read(f,n):
    check(0<=n<=CHUNK,"read_bound")
    b=bytearray()
    while len(b)<n:
        x=f.read(n-len(b));check(bool(x),"truncated");b.extend(x)
    return bytes(b)

def exact_write(f,b):
    view=memoryview(b)
    while view:
        n=f.write(view);check(type(n) is int and 0<n<=len(view),"short_write");view=view[n:]

def frame_size(r):
    return 4+len(canon(record(r)))+(r[4] if r[1]=="f" else 0)+32

def frames(db,limit):
    # Bound plaintext including framing, plus room for CMS BER/header/tag.
    check(type(limit) is int and MIN_SHARD<=limit<=MAX_SHARD,"shard_size")
    maxplain=limit-MIB;batch=[];size=4
    for r in db.execute(TABLE+" ORDER BY path"):
        length=frame_size(r)
        check(length+4<=maxplain,"oversize_record")
        if batch and (size+length>maxplain or len(batch)>=MAX_RECORDS):
            yield batch,size;batch=[];size=4
        batch.append(r);size+=length
    if batch:yield batch,size

def write_frame(root,r,dst):
    check_source_row(root,r);b=canon(record(r))
    check(len(b)<=MAX_HEADER,"record_header")
    exact_write(dst,struct.pack(">I",len(b)));exact_write(dst,b)
    h=hashlib.sha256()
    if r[1]=="f":
        with parentfd(root,r[0]) as (fd,n):
            f=os.open(n,OPEN_FILE|os.O_NOATIME,dir_fd=fd)
            with os.fdopen(f,"rb",buffering=0) as inp:
                check(row(r[0],os.fstat(inp.fileno()))==r,"file_race")
                remaining=r[4]
                while remaining:
                    data=exact_read(inp,min(CHUNK,remaining));h.update(data);exact_write(dst,data);remaining-=len(data)
                check(not inp.read(1) and row(r[0],os.fstat(inp.fileno()))==r,"file_mutated")
            check(row(r[0],os.stat(n,dir_fd=fd,follow_symlinks=False))==r,"file_replaced")
    exact_write(dst,h.digest())

@contextlib.contextmanager
def keyfile(path,pin=None,private=False):
    fd=os.open(path,OPEN_FILE)
    try:
        s=os.fstat(fd)
        check(stat.S_ISREG(s.st_mode) and s.st_size<=1024*1024 and s.st_nlink==1,"keyfile")
        if private:check(s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600,"private_key_mode")
        else:
            check(hex64(pin),"certificate_pin")
            with os.fdopen(os.dup(fd),"rb") as f:
                b=f.read(1024*1024+1)
                check(hashlib.sha256(b).hexdigest()==pin and b"PRIVATE KEY" not in b and b"BEGIN CERTIFICATE" in b,"certificate_pin")
            os.lseek(fd,0,os.SEEK_SET)
        yield fd
        check(file_sig(os.fstat(fd))==file_sig(s),"keyfile_changed")
    finally:os.close(fd)

def openssl_key(op,fd,data,cert):
    cmd=["/usr/bin/openssl","pkeyutl",op,"-inkey","/proc/self/fd/"+str(fd)]+(["-certin"] if cert else [])+OAEP
    try:r=subprocess.run(cmd,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,pass_fds=(fd,))
    except Exception:raise Stop("openssl_oaep_unavailable")
    check(r.returncode==0,"openssl_oaep_unavailable")
    return r.stdout

def wrap(fd,k):
    b=openssl_key("-encrypt",fd,k,True);check(256<=len(b)<=1024,"recipient_rsa_key_size");return b

def unwrap(fd,b):
    check(256<=len(b)<=1024,"wrapped_size")
    k=openssl_key("-decrypt",fd,b,False);check(len(k)==32,"unwrap_size");return k

def mac_range(f,n,k):
    f.seek(0);h=hmac.new(k,digestmod=hashlib.sha256)
    while n:
        b=exact_read(f,min(CHUNK,n));h.update(b);n-=len(b)
    return h.digest()

def sha_file(f,size):
    f.seek(0);h=hashlib.sha256()
    while size:
        b=exact_read(f,min(CHUNK,size));h.update(b);size-=len(b)
    check(not f.read(1),"shard_grew")
    return h.hexdigest()

def export_one(root,rows,plain_size,index_id,seq,limit,folder,cert,pin):
    check(type(seq) is int and 0<=seq<MAX_PATHS and hex64(index_id),"shard_identity")
    private_dir(folder)
    # An interrupted partial contains ciphertext only; no auto overwrite/resend.
    name="shard-%08d.hraw"%seq;final=os.path.join(folder,name);partial=final+".partial"
    k=os.urandom(32)
    with keyfile(cert,pin) as cfd:
        header=canon({"schema":1,"algorithm":ALG,"recipient_sha256":pin,"snapshot":index_id,"sequence":seq,"records":len(rows),"plain_bytes":plain_size,"wrapped_mac":b64(wrap(cfd,k))})
        check(len(header)<=MAX_HEADER,"header")
        frame=MAGIC+struct.pack(">I",len(header))+header
        fd=os.open(partial,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w+b",buffering=0) as f:
            exact_write(f,frame)
            cmd=["/usr/bin/openssl","cms","-encrypt","-binary","-stream","-outform","DER","-aes256","-recip","/proc/self/fd/"+str(cfd)]+CMSOAEP
            p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=f,stderr=subprocess.DEVNULL,pass_fds=(cfd,),bufsize=0)
            try:
                for r in rows:write_frame(root,r,p.stdin)
                exact_write(p.stdin,struct.pack(">I",0));p.stdin.close()
                check(p.wait(timeout=120)==0,"cms_encrypt_unsupported")
            except BaseException:
                p.kill();p.wait()
                raise
            n=os.fstat(f.fileno()).st_size
            check(len(frame)<n and n+32<=limit,"cipher_size")
            tag=mac_range(f,n,k);f.seek(0,os.SEEK_END);exact_write(f,tag);f.flush();os.fsync(f.fileno())
            size=n+32;digest=sha_file(f,size)
    # Atomic no-overwrite publish of exact encrypted shard.
    os.link(partial,final);os.unlink(partial);syncdir(folder)
    return {"schema":1,"snapshot":index_id,"sequence":seq,"records":len(rows),"plain_bytes":plain_size,"stored_bytes":size,"sha256":digest,"name":name}

def export_shards(source,index,index_id,folder,cert,pin,limit=128*MIB,prior_receipts=(),prove_prior=None):
    """Each yield is NEW immutable ciphertext only. Prior receipts must be a
    contiguous authenticated and independently read-verified remote prefix.
    prove_prior(receipt) must return exactly True after verifying remote
    version, exact bytes/SHA and job/cert binding; never resends or regenerates.
    Pending/ambiguous receipts are not eligible. Caller must resolve by reader
    before passing them; unresolved .partial/final paths stop O_EXCL.
    Exhaust the generator and call source_closure before sealing.
    """
    check(isinstance(prior_receipts,(list,tuple)) and len(prior_receipts)<=MAX_PATHS,"resume_receipts")
    check(not prior_receipts or callable(prove_prior),"resume_reader_required")
    for seq,r in enumerate(prior_receipts):valid_receipt(r,index_id,seq)
    fd=rootfd(source)
    try:
        with ro_index(index,index_id) as db:
            verify_source(fd,db)
            total=0
            for seq,(rows,n) in enumerate(frames(db,limit)):
                total+=1
                if seq<len(prior_receipts):
                    r=prior_receipts[seq]
                    check(r["records"]==len(rows) and r["plain_bytes"]==n,"resume_plan_mismatch")
                    check(prove_prior(dict(r)) is True,"resume_remote_proof")
                    continue
                yield export_one(fd,rows,n,index_id,seq,limit,folder,cert,pin)
            check(total>=len(prior_receipts),"resume_extra_receipts")
            verify_source(fd,db)
    finally:os.close(fd)

def source_closure(source,index,index_id,receipts,limit=128*MIB):
    """Explicit end-of-job source gate, independent of generator exhaustion.
    Receipt list is transport's authenticated version-pinned/read-verified list.
    This verifies exact deterministic plan, count, bytes and unchanged entire
    source snapshot, not remote object storage or message classification.
    """
    check(isinstance(receipts,(tuple,list)) and 0<len(receipts)<=MAX_PATHS,"closure_receipts")
    for seq,r in enumerate(receipts):valid_receipt(r,index_id,seq)
    fd=rootfd(source)
    try:
        with ro_index(index,index_id) as db:
            verify_source(fd,db)
            records=files=logical_bytes=plain=stored=shards=0;h=hashlib.sha256()
            for seq,(rows,n) in enumerate(frames(db,limit)):
                check(seq<len(receipts),"closure_missing")
                r=receipts[seq]
                check(r["records"]==len(rows) and r["plain_bytes"]==n,"closure_plan_mismatch")
                records+=len(rows);plain+=n;stored+=r["stored_bytes"];shards+=1
                files+=sum(x[1]=="f" for x in rows);logical_bytes+=sum(x[4] for x in rows if x[1]=="f")
                h.update(canon(r)+b"\n")
            check(shards==len(receipts),"closure_extra")
            expected=db.execute("SELECT count(*),sum(CASE WHEN kind='f' THEN 1 ELSE 0 END),coalesce(sum(CASE WHEN kind='f' THEN size ELSE 0 END),0) FROM inventory").fetchone()
            check(expected==(records,files,logical_bytes),"closure_index_totals")
            return {"schema":1,"snapshot":index_id,"records":records,"files":files,"logical_file_bytes":logical_bytes,"plain_bytes":plain,"stored_bytes":stored,"shards":shards,"receipts_sha256":h.hexdigest(),"source_unchanged":True}
    finally:os.close(fd)

def valid_receipt(r,index_id,seq):
    check(type(r) is dict and set(r)=={"schema","snapshot","sequence","records","plain_bytes","stored_bytes","sha256","name"},"receipt_fields")
    check(type(r["schema"]) is int and r["schema"]==1 and r["snapshot"]==index_id and type(r["sequence"]) is int and r["sequence"]==seq and r["name"]=="shard-%08d.hraw"%seq and hex64(r["sha256"]),"receipt_identity")
    check(type(r["records"]) is int and 1<=r["records"]<=MAX_RECORDS and type(r["plain_bytes"]) is int and 4<r["plain_bytes"]<=MAX_SHARD and type(r["stored_bytes"]) is int and 32<r["stored_bytes"]<=MAX_SHARD,"receipt_bounds")

def read_header(f,r,pin):
    f.seek(0);check(exact_read(f,len(MAGIC))==MAGIC,"magic")
    n=struct.unpack(">I",exact_read(f,4))[0];check(0<n<=MAX_HEADER,"header_size")
    b=exact_read(f,n)
    try:d=json.loads(b.decode("ascii"))
    except Exception:raise Stop("header_json")
    check(canon(d)==b and set(d)=={"schema","algorithm","recipient_sha256","snapshot","sequence","records","plain_bytes","wrapped_mac"},"header_fields")
    check(d["schema"]==1 and d["algorithm"]==ALG and d["recipient_sha256"]==pin and all(d[k]==r[k] for k in ("snapshot","sequence","records","plain_bytes")),"header_identity")
    return d,f.tell()

def restore_frame(root,ledger,src,b,remaining):
    r=decode_record(b)
    check(frame_size(r)<=remaining,"frame_bound")
    check(r[8]==os.geteuid() and r[9]==os.getegid(),"owner_mapping_required")
    check(ledger.execute("SELECT 1 FROM inventory WHERE path=?",(r[0],)).fetchone() is None,"duplicate_path")
    h=hashlib.sha256()
    if not r[0]:
        check(r[1]=="d","root_record")
    else:
        with parentfd(root,r[0]) as (fd,n):
            if r[1]=="d":
                os.mkdir(n,0o700,dir_fd=fd)
            else:
                out=os.open(n,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY|os.O_CLOEXEC,0o600,dir_fd=fd)
                with os.fdopen(out,"wb",buffering=0) as f:
                    remain=r[4]
                    while remain:
                        data=exact_read(src,min(CHUNK,remain));h.update(data);exact_write(f,data);remain-=len(data)
                    check(hmac.compare_digest(h.digest(),exact_read(src,32)),"record_digest")
                    os.fsync(f.fileno())
                check(r[8]==os.geteuid() and r[9]==os.getegid(),"owner_mapping_required")
                f=os.open(n,OPEN_FILE,dir_fd=fd)
                try:
                    os.fchmod(f,r[7]);os.utime(f,ns=(r[5],r[5]));os.fsync(f)
                finally:os.close(f)
                ledger.execute("INSERT INTO inventory VALUES(?,?,?,?,?,?,?,?,?,?,?)",r)
                return 4+len(b)+r[4]+32
    check(hmac.compare_digest(h.digest(),exact_read(src,32)),"record_digest")
    ledger.execute("INSERT INTO inventory VALUES(?,?,?,?,?,?,?,?,?,?,?)",r)
    return 4+len(b)+32

def restore_one(root,ledger,folder,r,cert_pin,private_key):
    path=os.path.join(folder,r["name"]);fd=os.open(path,OPEN_FILE)
    with os.fdopen(fd,"rb",buffering=0) as f:
        before=os.fstat(f.fileno())
        check(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==r["stored_bytes"],"stored_size")
        check(sha_file(f,before.st_size)==r["sha256"],"stored_sha256")
        d,offset=read_header(f,r,cert_pin)
        tail=before.st_size-32;check(offset<tail,"cipher_bounds")
        with keyfile(private_key,private=True) as pfd:
            k=unwrap(pfd,unb64(d["wrapped_mac"]))
            expected=mac_range(f,tail,k);f.seek(tail)
            check(hmac.compare_digest(expected,exact_read(f,32)) and file_sig(os.fstat(f.fileno()))==file_sig(before),"hmac_invalid")
            # HMAC and independent expected SHA already checked. Feed ciphertext
            # only, never write plaintext archive to disk. Re-check ciphertext
            # identity during the second pass; failed destination stays quarantined.
            cmd=["openssl","cms","-decrypt","-binary","-inform","DER","-inkey","/proc/self/fd/"+str(pfd)]
            p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,pass_fds=(pfd,))
            errors=[]
            def feed():
                try:
                    f.seek(0);h=hmac.new(k,digestmod=hashlib.sha256);remain=tail
                    first=exact_read(f,offset);h.update(first);remain-=offset
                    while remain:
                        b=exact_read(f,min(CHUNK,remain));h.update(b);exact_write(p.stdin,b);remain-=len(b)
                    check(hmac.compare_digest(h.digest(),expected),"cipher_changed")
                except BaseException as e:errors.append(e)
                finally:p.stdin.close()
            t=threading.Thread(target=feed,daemon=True);t.start()
            try:
                count=0;nbytes=4
                with ledger:
                    while True:
                        n=struct.unpack(">I",exact_read(p.stdout,4))[0]
                        if n==0:break
                        check(0<n<=MAX_HEADER and count<r["records"],"frame_count")
                        nbytes+=restore_frame(root,ledger,p.stdout,exact_read(p.stdout,n),r["plain_bytes"]-nbytes);count+=1
                        check(nbytes<=r["plain_bytes"],"plain_bound")
                    check(not p.stdout.read(1),"trailing_plain")
                    t.join(120)
                    check(not t.is_alive() and not errors and p.wait(timeout=120)==0,"cms_decrypt_failed")
                    check(count==r["records"] and nbytes==r["plain_bytes"] and file_sig(os.fstat(f.fileno()))==file_sig(before),"restore_count_or_race")
            except BaseException:
                p.kill();p.wait();t.join(5);raise
            finally:p.stdout.close()

def finish_directories(root,ledger):
    # Apply final times/modes after all descendants are created, not before.
    for r in ledger.execute(TABLE+" WHERE kind='d' ORDER BY length(path) DESC,path DESC"):
        check(r[8]==os.geteuid() and r[9]==os.getegid(),"owner_mapping_required")
        if not r[0]:
            # Restore sandbox must stay private, even if source root differed.
            check(r[7]==0o700,"root_mode_mapping_required");f=os.dup(root)
        else:
            with parentfd(root,r[0]) as (fd,n):f=os.open(n,OPEN_DIR,dir_fd=fd)
        try:os.fchmod(f,r[7]);os.utime(f,ns=(r[5],r[5]));os.fsync(f)
        finally:os.close(f)

def restore_shards(folder,receipts,index_id,cert_pin,private_key,destination,ledger_path):
    """Restore in a NEW isolated private destination, never merge with live mail.
    The caller must supply independently trusted receipt list + snapshot pin.
    No auto publication; on failure leave quarantine intact.
    """
    check(hex64(index_id) and hex64(cert_pin) and isinstance(receipts,(tuple,list)) and 0<len(receipts)<=MAX_PATHS,"restore_manifest")
    private_dir(os.path.dirname(destination));private_dir(folder)
    for seq,r in enumerate(receipts):valid_receipt(r,index_id,seq)
    os.mkdir(destination,0o700);fd=rootfd(destination);ledger=newdb(ledger_path)
    try:
        for r in receipts:restore_one(fd,ledger,folder,r,cert_pin,private_key)
        actual,n=digest_rows(ledger.execute(TABLE+" ORDER BY path"))
        check(actual==index_id and n==sum(r["records"] for r in receipts),"snapshot_restore_mismatch")
        finish_directories(fd,ledger)
        return {"snapshot":actual,"records":n,"verified":True}
    finally:
        ledger.close();os.close(fd);syncdir(os.path.dirname(destination))


META_MAGIC=b"HMAIL-META-ETM-1\n"
MAX_META=4*MIB

def seal_manifest_bytes(payload,folder,index_id,cert,pin,data_cert_pin):
    """RAM-only manifest plaintext (<=4MiB), distinct recovery certificate.
    Returns ciphertext receipt to be independently version/SHA pinned and signed
    by the authorized transport closure, never a plaintext manifest file.
    """
    check(isinstance(payload,bytes) and 0<len(payload)<=MAX_META,"manifest_size")
    check(hex64(index_id) and hex64(pin) and hex64(data_cert_pin) and pin!=data_cert_pin,"metadata_recipient_separation")
    private_dir(folder);name="closure.hmeta"
    final=os.path.join(folder,name);partial=final+".partial";k=os.urandom(32)
    with keyfile(cert,pin) as cfd:
        header=canon({"schema":1,"algorithm":ALG,"purpose":"closure-manifest","recipient_sha256":pin,"data_recipient_sha256":data_cert_pin,"snapshot":index_id,"plain_bytes":len(payload),"wrapped_mac":b64(wrap(cfd,k))})
        check(len(header)<=MAX_HEADER,"manifest_header")
        fd=os.open(partial,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w+b",buffering=0) as f:
            exact_write(f,META_MAGIC+struct.pack(">I",len(header))+header)
            cmd=["/usr/bin/openssl","cms","-encrypt","-binary","-stream","-outform","DER","-aes256","-recip","/proc/self/fd/"+str(cfd)]+CMSOAEP
            res=subprocess.run(cmd,input=payload,stdout=f,stderr=subprocess.DEVNULL,pass_fds=(cfd,),timeout=60)
            check(res.returncode==0,"manifest_cms_encrypt")
            n=os.fstat(f.fileno()).st_size;check(len(header)<n<=MAX_META+MIB-32,"manifest_cipher_size")
            tag=mac_range(f,n,k);f.seek(0,os.SEEK_END);exact_write(f,tag);os.fsync(f.fileno())
            size=n+32;digest=sha_file(f,size)
    os.link(partial,final);os.unlink(partial);syncdir(folder)
    return {"schema":1,"snapshot":index_id,"plain_bytes":len(payload),"stored_bytes":size,"sha256":digest,"name":name}

def open_manifest_bytes(folder,r,index_id,cert_pin,data_cert_pin,private_key):
    """Return verified manifest bytes in memory on separate recovery custody.
    The receipt and snapshot must originate from independently trusted signed
    source/transport evidence. Full replacement by a public-key holder cannot
    be prevented by public-key encryption or EtM alone.
    """
    check(type(r) is dict and set(r)=={"schema","snapshot","plain_bytes","stored_bytes","sha256","name"},"manifest_receipt")
    check(type(r["schema"]) is int and r["schema"]==1 and r["snapshot"]==index_id and r["name"]=="closure.hmeta" and hex64(r["sha256"]),"manifest_identity")
    check(hex64(index_id) and hex64(cert_pin) and hex64(data_cert_pin) and cert_pin!=data_cert_pin,"metadata_recipient_separation")
    check(type(r["plain_bytes"]) is int and 0<r["plain_bytes"]<=MAX_META and type(r["stored_bytes"]) is int and 32<r["stored_bytes"]<=MAX_META+MIB,"manifest_receipt_bounds")
    private_dir(folder);fd=os.open(os.path.join(folder,r["name"]),OPEN_FILE)
    with os.fdopen(fd,"rb",buffering=0) as f:
        before=os.fstat(f.fileno())
        check(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==r["stored_bytes"],"manifest_stored_size")
        check(sha_file(f,before.st_size)==r["sha256"],"manifest_sha")
        f.seek(0);check(exact_read(f,len(META_MAGIC))==META_MAGIC,"manifest_magic")
        n=struct.unpack(">I",exact_read(f,4))[0];check(0<n<=MAX_HEADER,"manifest_header_size")
        b=exact_read(f,n)
        try:d=json.loads(b.decode("ascii"))
        except Exception:raise Stop("manifest_header_json")
        check(type(d) is dict and canon(d)==b and set(d)=={"schema","algorithm","purpose","recipient_sha256","data_recipient_sha256","snapshot","plain_bytes","wrapped_mac"},"manifest_header_fields")
        check(d["schema"]==1 and d["algorithm"]==ALG and d["purpose"]=="closure-manifest" and d["recipient_sha256"]==cert_pin and d["data_recipient_sha256"]==data_cert_pin and d["snapshot"]==index_id and d["plain_bytes"]==r["plain_bytes"],"manifest_header_identity")
        offset=f.tell();tail=before.st_size-32;check(offset<tail,"manifest_cipher_bounds")
        with keyfile(private_key,private=True) as pfd:
            k=unwrap(pfd,unb64(d["wrapped_mac"]));expected=mac_range(f,tail,k);f.seek(tail)
            check(hmac.compare_digest(expected,exact_read(f,32)) and file_sig(os.fstat(f.fileno()))==file_sig(before),"manifest_hmac")
            # Small bounded metadata payload; second pass HMAC verified before
            # subprocess decrypts. Avoid writing any plaintext staging file.
            f.seek(0);all_data=f.read(tail)
            check(len(all_data)==tail and hmac.compare_digest(hmac.new(k,all_data,hashlib.sha256).digest(),expected),"manifest_cipher_changed")
            cmd=["/usr/bin/openssl","cms","-decrypt","-binary","-inform","DER","-inkey","/proc/self/fd/"+str(pfd)]
            res=subprocess.run(cmd,input=all_data[offset:],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,pass_fds=(pfd,),timeout=60)
            check(res.returncode==0 and len(res.stdout)==r["plain_bytes"] and file_sig(os.fstat(f.fileno()))==file_sig(before),"manifest_decrypt")
            return res.stdout
