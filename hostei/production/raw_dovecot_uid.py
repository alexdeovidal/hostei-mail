"""Dovecot Maildir UID-list v3 adapter for a selected bounded partition.
No mailbox listing, message reads or Dovecot mutation. Spec:
https://doc.dovecot.org/2.3/admin_manual/mailbox_formats/maildir/
A UID-list can lag filename flags; compare only immutable base, never UID guess.
"""
import os
import re
import stat
from raw_b2_transport import require
import raw_mail_backup_lab as m

META_CAP=16*1024*1024
MAX_COUNT=64
U32=4294967295

def base(name):
    require(isinstance(name,bytes) and 0<len(name)<=1024 and b"/" not in name and b"\x00" not in name and b"\r" not in name and b"\n" not in name,"uid_filename")
    p=name.split(b":2,",1)
    require(bool(p[0]),"uid_filename")
    return p[0]

def number(raw):
    require(re.fullmatch(rb"[1-9][0-9]{0,9}",raw) is not None,"uid_number")
    i=int(raw)
    require(0<i<=U32,"uid_range")
    return i

def parse(raw,selected):
    require(isinstance(raw,bytes) and 0<len(raw)<=META_CAP and raw.endswith(b"\n"),"uidlist_bound")
    require(isinstance(selected,list) and 1<=len(selected)<=MAX_COUNT,"selection_count")
    wanted={base(p):p for p in selected}
    require(len(wanted)==len(selected),"selection_alias")
    header,body=raw.split(b"\n",1)
    fields=header.split(b" ")
    require(fields[0]==b"3","uidlist_version")
    v=[x[1:] for x in fields[1:] if x.startswith(b"V")]
    n=[x[1:] for x in fields[1:] if x.startswith(b"N")]
    require(len(v)==len(n)==1,"uidlist_header")
    vv,nn=number(v[0]),number(n[0])
    previous=0;found={}
    for line in body.splitlines():
        a,sep,name=line.partition(b" :")
        require(sep and name and b"\x00" not in line,"uidlist_row")
        uid=number(a.split(b" ",1)[0])
        # Dovecot v3 appends lines without rewriting N. The official reader
        # rejects unordered/UINT32_MAX UID and raises next_uid to last+1.
        # N alone is not a validity ceiling (that check is v1-only).
        require(previous<uid<U32,"uidlist_uid_order_or_overflow")
        previous=uid
        k=base(name)
        if k in wanted:
            require(k not in found,"uidlist_filename_collision")
            found[k]=uid
    require(set(found)==set(wanted),"uid_unassigned_or_stale")
    # Lower bound from this stable control file, not a live IMAP STATUS
    # assertion: an independent Dovecot index may have higher next_uid.
    return vv,max(nn,previous+1),{wanted[k]:u for k,u in found.items()}

def uid_entries(root,folder,candidates):
    """Candidates must be exact authenticated prior metadata rows, one folder.
    A live stable read of uidlist assigns UID; changed or missing rows HOLD.
    Returns only in-process entries; caller never logs filenames or values.
    """
    require(isinstance(folder,bytes) and isinstance(candidates,list) and 1<=len(candidates)<=MAX_COUNT,"candidate")
    m.parts(folder,root=True)
    prefix=folder+b"/" if folder else b""
    names=[]
    for e in candidates:
        require(set(e)=={"path","device","inode","bytes","mtime_ns"},"candidate_fields")
        p=e["path"];m.parts(p)
        require(p.startswith(prefix) and len(p[len(prefix):].split(b"/"))==2 and p[len(prefix):].split(b"/")[0] in (b"cur",b"new"),"candidate_folder")
        names.append(p.rsplit(b"/",1)[1])
    fd=m.rootfd(root)
    try:
        p=prefix+b"dovecot-uidlist"
        with m.parentfd(fd,p) as (parent,name):
            before=os.stat(name,dir_fd=parent,follow_symlinks=False)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=META_CAP,"uidlist_stat")
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            with os.fdopen(f,"rb") as stream:
                started=os.fstat(stream.fileno())
                pin=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
                require(pin(started)==pin(before),"uidlist_race")
                raw=stream.read(META_CAP+1)
                after=os.fstat(stream.fileno())
                require(len(raw)==before.st_size and pin(after)==pin(before) and pin(os.stat(name,dir_fd=parent,follow_symlinks=False))==pin(before),"uidlist_drift")
        vv,nn,uids=parse(raw,names)
        return [dict(e,uidvalidity=vv,uid=uids[name]) for e,name in zip(candidates,names)]
    finally:os.close(fd)

def prepare(root,index,folder,candidates,extra_metadata=()):
    """Map twice around immutable selected index. Export rechecks all stats.
    A mismatch quarantines the new index; never revise or overwrite it.
    """
    from raw_selected_partition import snapshot_selected
    prefix=folder+b"/" if folder else b""
    uidlist=prefix+b"dovecot-uidlist"
    require(uidlist not in extra_metadata,"duplicate_uid_metadata")
    entries=uid_entries(root,folder,candidates)
    coverage=snapshot_selected(root,index,folder,entries,tuple(extra_metadata)+(uidlist,))
    require(uid_entries(root,folder,candidates)==entries,"uid_mapping_drift")
    return coverage
