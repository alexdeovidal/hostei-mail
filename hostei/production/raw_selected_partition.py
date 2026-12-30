"""Bounded pilot selection from prior exact Maildir metadata.
No directory enumeration or whole-domain walk. Requires a trusted, current
UIDVALIDITY/UID adapter and operator-pinned selection (future live gate).
"""
import hashlib
import os
import stat
from raw_b2_transport import Hold,require
import raw_mail_backup_lab as m

MAX_COUNT=64
MAX_BYTES=16*1024*1024
META={"dovecot-uidlist","dovecot-keywords","subscriptions","dovecot-uidvalidity","dovecot-uidvalidity.sync","dovecot.mailbox.log"}


def lookup(root,path):
    if not path:return m.row(b"",os.fstat(root))
    with m.parentfd(root,path) as (fd,n):
        s=os.stat(n,dir_fd=fd,follow_symlinks=False)
        require(s.st_dev==os.fstat(root).st_dev,"mount")
        return m.row(path,s)


def snapshot_selected(root,index,folder,entries,metadata=()):
    """entries from existing pinned UID/file metadata, not a speculative scan.
    Exact paths bytes, UID validated by caller against current durable uidlist.
    Only re-stat bounded selected files, ancestors and explicit metadata.
    """
    require(isinstance(folder,bytes),"folder_path")
    m.parts(folder,root=True)
    require(isinstance(entries,list) and 1<=len(entries)<=MAX_COUNT,"pilot_count")
    prefix=folder+b"/" if folder else b""
    seen=set();uids=set();total=0
    allowed=set();dirs={b""}
    for e in entries:
        require(set(e)=={"path","uid","uidvalidity","device","inode","bytes","mtime_ns"} and
                all(type(e[k]) is int and e[k]>=0 for k in ("uid","uidvalidity","device","inode","bytes","mtime_ns")) and
                e["uid"]>0 and e["uidvalidity"]>0 and e["bytes"]>0,"entry")
        p=e["path"];m.parts(p)
        require(p.startswith(prefix) and len(p[len(prefix):].split(b"/"))==2 and
                p[len(prefix):].split(b"/")[0] in (b"cur",b"new"),"folder_scope")
        require(p not in seen and (e["uidvalidity"],e["uid"]) not in uids,"duplicate_selection")
        seen.add(p);uids.add((e["uidvalidity"],e["uid"]));total+=e["bytes"];allowed.add(p)
        require(total<=MAX_BYTES,"pilot_bytes")
    require(len({x[0] for x in uids})==1,"uidvalidity_scope")
    require(isinstance(metadata,(list,tuple)) and len(metadata)<=8,"metadata_count")
    for p in metadata:
        m.parts(p)
        require(p not in allowed and p.startswith(prefix) and p[len(prefix):].decode("ascii") in META,"metadata_scope")
        allowed.add(p)
    for p in allowed:
        parts=p.split(b"/")
        for i in range(1,len(parts)):dirs.add(b"/".join(parts[:i]))
    # Include exact existing standard folders, not an enumeration.
    for sub in (b"cur",b"new",b"tmp"):
        dirs.add(prefix+sub)
    fd=m.rootfd(root);db=m.newdb(index)
    try:
        rows=[]
        for path in sorted(dirs|allowed):
            r=lookup(fd,path)
            require(r[1]==("d" if path in dirs else "f"),"selected_type")
            rows.append(r)
        by={r[0]:r for r in rows}
        for e in entries:
            r=by[e["path"]]
            require((r[2],r[3],r[4],r[5])==(e["device"],e["inode"],e["bytes"],e["mtime_ns"]),"selected_file_drift")
        meta_bytes=sum(by[p][4] for p in metadata)
        require(meta_bytes<=16*m.MIB,"metadata_bytes")
        with db:
            db.executemany("INSERT INTO inventory VALUES(?,?,?,?,?,?,?,?,?,?,?)",rows)
            sid,n=m.digest_rows(db.execute(m.TABLE+" ORDER BY path"))
            db.execute("INSERT INTO meta VALUES('snapshot',?)",(sid,))
        return {"snapshot":sid,"records":n,"files":len(allowed),"logical_file_bytes":total+meta_bytes,
                "messages":len(entries),"message_bytes":total,"uidvalidity":next(iter(uids))[0],"status":"PARTIAL"}
    finally:db.close();os.close(fd);m.syncdir(os.path.dirname(index))


def export_selected(root,index,identity,folder,cert,pin):
    """Exactly one bounded independent ciphertext shard, no whole-tree check."""
    fd=m.rootfd(root)
    try:
        with m.ro_index(index,identity) as db:
            planned=list(m.frames(db,64*m.MIB))
            require(len(planned)==1,"pilot_one_shard")
            rows,n=planned[0]
            require(n<=64*m.MIB and len(rows)<=MAX_COUNT+128,"pilot_bound")
            for r in rows:m.check_source_row(fd,r)
            receipt=m.export_one(fd,rows,n,identity,0,64*m.MIB,folder,cert,pin)
            # The captured bytes are exact at read; post-read source change
            # is recorded separately, never a global completeness claim.
            changed_files=changed_dirs=0
            for r in rows:
                try:m.check_source_row(fd,r)
                except Exception:
                    if r[1]=="f":changed_files+=1
                    else:changed_dirs+=1
            return receipt,{"status":"PARTIAL","global_complete":False,"post_read_changed_files":changed_files,"post_read_changed_dirs":changed_dirs,
                            "snapshot":identity,"records":receipt["records"],"stored_bytes":receipt["stored_bytes"]}
    finally:os.close(fd)
