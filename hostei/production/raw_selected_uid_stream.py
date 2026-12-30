"""Bounded selected-name Dovecot UIDLIST v3 stream lookup.
Read-only source metadata; no directory scan, full map, message reads or writes.
The 20 MiB cap is lookup-only, not authority to enlarge encrypted metadata backup.
"""
import math
import os
import stat
import time
from raw_b2_transport import Hold,require
from raw_dovecot_uid import base,number,U32,MAX_COUNT
import raw_mail_backup_lab as m

LOOKUP_CAP=20*1024*1024
MAX_LINE=4096
GUARD_BYTES=64*1024
GUARD_LINES=512

def gate(guard,deadline):
    require(callable(guard) and type(deadline) in (int,float) and math.isfinite(deadline) and time.time()<deadline,"uid_lookup_deadline")
    stop=time.monotonic()+(deadline-time.time())
    def check():
        require(time.time()<deadline and time.monotonic()<stop,"uid_lookup_deadline")
        require(guard() is True,"uid_lookup_health")
        require(time.time()<deadline and time.monotonic()<stop,"uid_lookup_deadline")
    return check

def parse_stream(stream,size,selected,guard,deadline):
    """One bounded line at a time. Only <=64 requested bases kept in RAM.
    Returns source UIDVALIDITY, next UID lower bound (not live IMAP STATUS),
    and selected filename->UID. No early stop before complete stable UIDLIST.
    """
    require(type(size) is int and 0<size<=LOOKUP_CAP,"uidlist_bound")
    require(isinstance(selected,list) and 1<=len(selected)<=MAX_COUNT,"selection_count")
    wanted={base(p):p for p in selected}
    require(len(wanted)==len(selected),"selection_alias")
    check=gate(guard,deadline);check()
    total=since=lines=0
    def readline():
        nonlocal total,since,lines
        if since+MAX_LINE+1>GUARD_BYTES or lines>=GUARD_LINES:
            check();since=lines=0
        raw=stream.readline(MAX_LINE+1)
        require(len(raw)<=MAX_LINE and raw.endswith(b"\n") and b"\x00" not in raw and b"\r" not in raw,"uidlist_line")
        total+=len(raw);since+=len(raw);lines+=1
        require(total<=size,"uidlist_size_drift")
        return raw[:-1]
    fields=readline().split(b" ")
    require(fields[0]==b"3","uidlist_version")
    v=[x[1:] for x in fields[1:] if x.startswith(b"V")]
    n=[x[1:] for x in fields[1:] if x.startswith(b"N")]
    require(len(v)==len(n)==1,"uidlist_header")
    vv,nn=number(v[0]),number(n[0])
    previous=0;found={}
    while total<size:
        line=readline()
        a,sep,name=line.partition(b" :")
        require(sep and name,"uidlist_row")
        uid=number(a.split(b" ",1)[0])
        require(previous<uid<U32,"uidlist_uid_order_or_overflow")
        previous=uid
        k=base(name)
        if k in wanted:
            require(k not in found,"uidlist_filename_collision")
            found[k]=uid
    require(total==size and stream.read(1)==b"","uidlist_size_drift")
    check()
    require(set(found)==set(wanted),"uid_unassigned_or_stale")
    return vv,max(nn,previous+1),{wanted[k]:u for k,u in found.items()}

def pin(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink,s.st_uid,s.st_gid)

def identity(s):
    return (s.st_dev,s.st_ino)

def candidate_stat(root,e):
    p=e["path"]
    with m.parentfd(root,p) as (parent,name):
        s=os.stat(name,dir_fd=parent,follow_symlinks=False)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_dev==os.fstat(root).st_dev,"candidate_type")
        require((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==(e["device"],e["inode"],e["bytes"],e["mtime_ns"]),"candidate_drift")
        return pin(s)

def lookup(root,folder,candidates,guard,deadline):
    """Stat only selected existing rows before/after complete UIDLIST stream.
    Returns in-process proof, never logs names, UID values or source paths.
    This is lookup only, not permission to include the large file in archive.
    """
    require(isinstance(folder,bytes) and isinstance(candidates,list) and 1<=len(candidates)<=MAX_COUNT,"candidate")
    m.parts(folder,root=True);prefix=folder+b"/" if folder else b""
    names=[];seen=set()
    for e in candidates:
        require(type(e) is dict and set(e)=={"path","device","inode","bytes","mtime_ns"},"candidate_fields")
        require(all(type(e[k]) is int and e[k]>=0 for k in ("device","inode","bytes","mtime_ns")),"candidate_fields")
        p=e["path"];m.parts(p)
        require(p not in seen and p.startswith(prefix) and len(p[len(prefix):].split(b"/"))==2 and p[len(prefix):].split(b"/")[0] in (b"cur",b"new"),"candidate_folder")
        seen.add(p);names.append(p.rsplit(b"/",1)[1])
    require(len({base(n) for n in names})==len(names),"selection_alias")
    check=gate(guard,deadline);check()
    fd=None
    try:
        fd=m.rootfd(root);root_id=identity(os.fstat(fd))
        before_rows=[]
        for e in candidates:
            check();before_rows.append(candidate_stat(fd,e))
        p=prefix+b"dovecot-uidlist"
        with m.parentfd(fd,p) as (parent,name):
            parent_id=identity(os.fstat(parent))
            before=os.stat(name,dir_fd=parent,follow_symlinks=False)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_dev==root_id[0] and 0<before.st_size<=LOOKUP_CAP,"uidlist_stat")
            check()
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NOATIME|os.O_NONBLOCK,dir_fd=parent)
            with os.fdopen(f,"rb") as stream:
                require(pin(os.fstat(stream.fileno()))==pin(before),"uidlist_race")
                vv,nn,uids=parse_stream(stream,before.st_size,names,lambda:(check() or True),deadline)
                require(pin(os.fstat(stream.fileno()))==pin(before) and pin(os.stat(name,dir_fd=parent,follow_symlinks=False))==pin(before),"uidlist_drift")
        # Re-open exact current folder via pinned root to detect ancestor replacement.
        with m.parentfd(fd,p) as (parent,name):
            require(identity(os.fstat(parent))==parent_id and pin(os.stat(name,dir_fd=parent,follow_symlinks=False))==pin(before),"uidlist_path_drift")
        for e,q in zip(candidates,before_rows):
            check();require(candidate_stat(fd,e)==q,"candidate_stat_drift")
        reopened=m.rootfd(root)
        try:require(identity(os.fstat(reopened))==root_id,"uidlist_root_drift")
        finally:os.close(reopened)
        check()
        return {"entries":[dict(e,uidvalidity=vv,uid=uids[name]) for e,name in zip(candidates,names)],
                "uidvalidity":vv,"next_uid_lower_bound":nn,"uidlist_stat":pin(before)}
    except OSError:
        raise Hold("uidlist_path_or_stat")
    finally:
        if fd is not None:os.close(fd)

def uid_entries(root,folder,candidates,guard,deadline):
    return lookup(root,folder,candidates,guard,deadline)["entries"]
