"""Offline synthetic-only Maildir batch stream and atomic checkpoint.
The destination is a SQLite fixture, NOT a Stalwart/JMAP server. No network access.
"""
import collections
import hashlib
import json
import os
import pathlib
import re
import sqlite3
import stat
from contextlib import contextmanager
from batch_fixture import IMAGE, check, scope, Rejected

BLOCK=1024*1024
MAX=128*1024*1024
FLAG_MAP={"S":"\\Seen","R":"\\Answered","F":"\\Flagged","D":"\\Draft","T":"\\Deleted","P":"$Forwarded"}

def ident(s):
    check(isinstance(s,str) and re.fullmatch(r"[a-zA-Z0-9._+-]+",s) and s not in (".",".."),"invalid component")
    return s

@contextmanager
def dirfd(parent, name):
    fd=os.open(ident(name),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent)
    try: yield fd
    finally: os.close(fd)

@contextmanager
def regular(parent,name):
    # Maildir filenames contain commas, colon, equals. Reject path traversal,
    # links, devices and FIFOs before reading. O_NONBLOCK prevents FIFO hangs.
    check(isinstance(name,str) and name not in (".","..") and "/" not in name and "\x00" not in name,"invalid file")
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    try:
        s=os.fstat(fd)
        check(stat.S_ISREG(s.st_mode) and s.st_size<=MAX,"unsupported file or oversized item")
        with os.fdopen(fd,"rb",closefd=False) as f: yield f,s
    finally: os.close(fd)

def signature(s): return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def scan_file(parent,name,keywords):
    base,sep,raw=name.partition(":2,")
    check(bool(base) and (not sep or raw.isalpha() or not raw),"unsupported Maildir filename")
    flags=[]
    for flag in raw:
        check(flag in FLAG_MAP or flag in keywords,"unknown Maildir flag")
        flags.append(FLAG_MAP.get(flag,keywords.get(flag)))
    check("\\Deleted" not in flags,"deleted message needs explicit decision")
    with regular(parent,name) as (f,s):
        sha=hashlib.sha256()
        while chunk:=f.read(BLOCK): sha.update(chunk)
        check(signature(s)==signature(os.fstat(f.fileno())),"file changed while scanning")
    return base,s.st_size,s.st_mtime_ns//1_000_000_000,sha.hexdigest(),json.dumps(sorted(set(flags))),signature(s)

class FixtureTarget:
    """Atomic local destination and checkpoint, including actual raw bytes.
    SQLite incremental blob API avoids loading all messages into RAM.
    """
    def __init__(self,path,pin):
        self.db=sqlite3.connect(path)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS pin(value TEXT PRIMARY KEY);
          CREATE TABLE IF NOT EXISTS folders(account TEXT, folder TEXT, subscribed INTEGER, PRIMARY KEY(account,folder));
          CREATE TABLE IF NOT EXISTS objects(id INTEGER PRIMARY KEY, account TEXT, folder TEXT, uid TEXT, size INTEGER, stamp INTEGER, sha TEXT, flags TEXT, raw BLOB, UNIQUE(account,folder,uid));
        """)
        with self.db:
            rows=self.db.execute("SELECT value FROM pin").fetchall()
            p=json.dumps(pin,sort_keys=True)
            if rows: check(rows==[(p,)],"destination pin mismatch")
            else: self.db.execute("INSERT INTO pin VALUES(?)",(p,))
    def close(self): self.db.close()
    def put(self,account,folder,uid,size,stamp,sha,flags,file,expected,crash=False):
        prior=self.db.execute("SELECT id,size,stamp,sha,flags FROM objects WHERE account=? AND folder=? AND uid=?",(account,folder,uid)).fetchone()
        if prior:
            check(tuple(prior[1:4])==(size,stamp,sha),"Maildir identity reused or content changed")
            if prior[4]!=flags:
                with self.db: self.db.execute("UPDATE objects SET flags=? WHERE id=?",(flags,prior[0]))
                return "flags"
            return "same"
        with self.db:
            row=self.db.execute("INSERT INTO objects(account,folder,uid,size,stamp,sha,flags,raw) VALUES(?,?,?,?,?,?,?,zeroblob(?))",(account,folder,uid,size,stamp,sha,flags,size)).lastrowid
            h=hashlib.sha256(); n=0
            with self.db.blobopen("objects","raw",row,readonly=False) as blob:
                while chunk:=file.read(BLOCK):
                    blob.write(chunk); h.update(chunk); n+=len(chunk)
                    if crash: raise Rejected("simulated interruption")
            check(n==size and h.hexdigest()==sha and signature(os.fstat(file.fileno()))==expected,"source changed while transferring")
        return "new"
    def verify(self):
        for row,size,expected in self.db.execute("SELECT id,size,sha FROM objects"):
            h=hashlib.sha256(); n=0
            with self.db.blobopen("objects","raw",row,readonly=True) as blob:
                while chunk:=blob.read(BLOCK): h.update(chunk); n+=len(chunk)
            check(n==size and h.hexdigest()==expected,"destination bytes changed")
    def keys(self):
        return set(self.db.execute("SELECT account,folder,uid FROM objects"))
    def summaries(self):
        return collections.Counter(self.db.execute("SELECT account,folder,sha,stamp,flags FROM objects"))

def inspect_job(job):
    check(set(job)=={"domain","destination","image","job_id","mailboxes"},"invalid job")
    check(job["domain"].endswith(".example") and job["destination"].startswith("fixture://") and job["image"]==IMAGE,"fixture pin mismatch")
    check(re.fullmatch(r"[a-z0-9-]{8,64}",job["job_id"]),"invalid job id")
    check(isinstance(job["mailboxes"],list) and job["mailboxes"],"missing accounts")
    seen=set(); dirs=set()
    for box in job["mailboxes"]:
        check(set(box)=={"address","directory","scheme","folders"},"invalid account metadata")
        scope(box["address"],job["domain"]); ident(box["directory"])
        check(box["address"] not in seen,"duplicate account")
        seen.add(box["address"])
        check(box["directory"] not in dirs,"source directory reused across accounts")
        dirs.add(box["directory"])
        check(box["scheme"] in ("sha512-crypt","md5-crypt"),"unsupported verifier class: stop whole job")
        check(isinstance(box["folders"],list) and box["folders"],"no folders")
        names=set(); paths=set()
        for folder in box["folders"]:
            check(set(folder)=={"name","directory","subscribed","keywords"},"unsupported folder configuration")
            check(isinstance(folder["name"],str) and folder["name"],"invalid folder name"); ident(folder["directory"])
            check(folder["name"] not in names and type(folder["subscribed"])==bool,"duplicate or invalid folder")
            names.add(folder["name"])
            check(folder["directory"] not in paths,"source directory reused across folders")
            paths.add(folder["directory"])
            check(isinstance(folder["keywords"],dict) and all(re.fullmatch("[a-z]",k) and re.fullmatch(r"[-a-zA-Z0-9_.]+",v) for k,v in folder["keywords"].items()),"unknown keyword map")
    return {k:job[k] for k in ("domain","destination","image","job_id")}

def traverse(root,job,target=None,crash=False):
    """Repeat scan on each pass. Stable Maildir unique base survives new→cur.
    A full metadata index is keyed by unique base; body memory ≤ one block.
    """
    source_keys=set()
    summary=collections.Counter(); outcomes=collections.Counter()
    folders_seen=set()
    rootfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for box in job["mailboxes"]:
            with dirfd(rootfd,box["directory"]) as accountfd:
                for folder in box["folders"]:
                    address,name=box["address"],folder["name"]
                    folders_seen.add((address,name,folder["subscribed"]))
                    with dirfd(accountfd,folder["directory"]) as folderfd:
                        for location in ("new","cur"):
                            with dirfd(folderfd,location) as locationfd:
                                for f in os.listdir(locationfd):
                                    uid,size,stamp,sha,flags,expected=scan_file(locationfd,f,folder["keywords"])
                                    key=(address,name,uid)
                                    check(key not in source_keys,"duplicate Maildir identity / concurrent rename: stop")
                                    source_keys.add(key); summary[(address,name,sha,stamp,flags)]+=1
                                    if target is not None:
                                        with regular(locationfd,f) as (stream,s):
                                            check(signature(s)==expected,"source changed after scan")
                                            outcomes[target.put(address,name,uid,size,stamp,sha,flags,stream,expected,crash)]+=1
    finally: os.close(rootfd)
    return source_keys,summary,folders_seen,outcomes

def run(root,job,target,crash=False):
    pin=inspect_job(job)
    check(target.db.execute("SELECT value FROM pin").fetchall()==[(json.dumps(pin,sort_keys=True),)],"destination pin mismatch")
    before,summary,folders,_=traverse(root,job)
    check(target.keys().issubset(before),"destination-only or source deletion: stop without changes")
    old=set(target.db.execute("SELECT account,folder,subscribed FROM folders"))
    check({x[:2] for x in old}.issubset({x[:2] for x in folders}),"destination-only folder")
    # Preflight all mailbox classes before any destination mutation; a second
    # scan checks drift. A mid-pass crash preserves committed items, no loss.
    with target.db:
        for a,f,s in folders:
            target.db.execute("INSERT INTO folders VALUES(?,?,?) ON CONFLICT(account,folder) DO UPDATE SET subscribed=excluded.subscribed",(a,f,s))
    after,summary2,folders2,result=traverse(root,job,target,crash)
    check(before==after and summary==summary2 and folders==folders2,"source drift; rerun delta before complete")
    check(target.keys()==after and target.summaries()==summary2,"target metadata mismatch")
    target.verify()
    return dict(result)
