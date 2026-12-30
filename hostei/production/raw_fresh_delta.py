"""Bounded fresh Maildir delta, metadata only. No mail body open or doveadm.
Source account/folder names are supplied privately by authorized operator.
Controller must encrypt receipts; output PARTIAL until all stable chunks close.
"""
import os,stat,re,time
from raw_recent_segments import need,Hold,COLS
from raw_dovecot_uid import base,number,U32

MAX_FOLDERS=512
MAX_ROOT_ENTRIES=1024
MAX_NAMES=8192
MAX_CANDIDATES=64
META_CAP=16*1024*1024
MAX_SEEN=200000
DAY=86400*1000000000

def component(x):
    need(isinstance(x,str),"component")
    try:raw=x.encode("utf8","strict")
    except UnicodeEncodeError:raise Hold("non_utf8_component")
    need(os.fsencode(x)==raw,"filesystem_encoding_roundtrip")
    need(0<len(raw)<=255 and x not in (".","..") and "/" not in x and "\x00" not in x,"component")
    return x
def open_dir(parent,name):
    return os.open(component(name),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
def rootfd(path):
    need(os.path.isabs(path) and os.path.realpath(path)==path,"root")
    return os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
def statpin(s):return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def meta_stat(fd,name,required=False,kind=None):
    try:s=os.stat(component(name),dir_fd=fd,follow_symlinks=False)
    except FileNotFoundError:
        need(not required,"missing_metadata");return None
    need(s.st_dev==os.fstat(fd).st_dev,"mount")
    if kind=="dir":need(stat.S_ISDIR(s.st_mode),"directory_type")
    if kind=="file":need(stat.S_ISREG(s.st_mode) and s.st_nlink==1,"metadata_type")
    return statpin(s)
def folder_pin(fd):
    return {"folder_stat":statpin(os.fstat(fd)),
            "cur":meta_stat(fd,"cur",True,"dir"),"new":meta_stat(fd,"new",True,"dir"),"tmp":meta_stat(fd,"tmp",True,"dir"),
            "uidlist":meta_stat(fd,"dovecot-uidlist",False,"file"),"keywords":meta_stat(fd,"dovecot-keywords",False,"file"),
            "subscriptions":meta_stat(fd,"subscriptions",False,"file")}
def check(health,deadline):
    need(time.monotonic()<deadline and health() is True,"health_or_deadline")

def inventory(root,whitelist,cutoff_ns,baseline,health,deadline):
    """Account roots and Maildir++ folder directories only. No cur/new scan.
    baseline private map of known folder pins, optional; absent means unknown.
    """
    need(type(cutoff_ns) is int and cutoff_ns>0 and 0<len(whitelist)<=23 and len(set(whitelist))==len(whitelist),"scope")
    fd=rootfd(root);out=[];missing=[]
    try:
        for account in sorted(whitelist):
            check(health,deadline)
            try:a=open_dir(fd,account)
            except FileNotFoundError:missing.append(account);continue
            try:
                before=statpin(os.fstat(a))
                candidates=[(account,None)]
                # Python3.6 compatibility: /proc/self/fd refers to already-open
                # directory handle, no arbitrary symlink traversal.
                with os.scandir("/proc/self/fd/"+str(a)) as entries:
                    for j,e in enumerate(entries,1):
                        need(j<=MAX_ROOT_ENTRIES,"account_root_entry_cap")
                        if j%32==0:check(health,deadline)
                        n=component(e.name)
                        if not n.startswith("."):continue
                        s=os.stat(n,dir_fd=a,follow_symlinks=False)
                        need(not stat.S_ISLNK(s.st_mode),"folder_symlink")
                        if stat.S_ISDIR(s.st_mode):
                            candidates.append((account+"/"+n,n))
                            need(len(candidates)+len(out)<=MAX_FOLDERS,"folder_cap")
                for rel,n in candidates:
                    check(health,deadline)
                    f=os.dup(a) if n is None else open_dir(a,n)
                    try:
                        pin=folder_pin(f)
                        known=baseline.get(rel)
                        names=("folder_stat","cur","new","tmp","uidlist","keywords","subscriptions")
                        changed=known!=pin if known is not None else True
                        recent=any(pin[k] is not None and max(pin[k][3],pin[k][4])>=cutoff_ns for k in names)
                        out.append({"folder":rel,"pin":pin,"known":known is not None,"changed":changed or recent,"recent_metadata":recent,
                                    "noncanonical_folder_validation_only":n is not None and any(ord(ch)>127 for ch in n)})
                    finally:os.close(f)
                need(statpin(os.fstat(a))==before,"account_dir_drift")
            finally:os.close(a)
        check(health,deadline)
        present={x["folder"] for x in out}
        missing_folders=sorted(x for x in baseline if x.split("/",1)[0] in whitelist and x not in present)
        return {"status":"PARTIAL","folders":out,"missing_accounts":missing,"missing_historical_folders_validation_only":missing_folders,"global_complete":False}
    finally:os.close(fd)

def read_uidmap(fd,health,deadline):
    pin=meta_stat(fd,"dovecot-uidlist",True,"file");need(0<pin[2]<=META_CAP,"uidlist_cap")
    f=os.open("dovecot-uidlist",os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    with os.fdopen(f,"rb") as stream:
        need(statpin(os.fstat(stream.fileno()))==pin,"uidlist_race")
        pieces=[];remaining=pin[2]
        while remaining>0:
            check(health,deadline)
            b=stream.read(min(1024*1024,remaining));need(bool(b),"uidlist_truncated")
            pieces.append(b);remaining-=len(b)
        raw=b"".join(pieces)
        need(len(raw)==pin[2] and not stream.read(1) and statpin(os.fstat(stream.fileno()))==pin,"uidlist_drift")
    need(meta_stat(fd,"dovecot-uidlist",True,"file")==pin and raw.endswith(b"\n"),"uidlist_pin")
    h,body=raw.split(b"\n",1);fields=h.split(b" ");need(fields[0]==b"3","uidlist_version")
    v=[x[1:] for x in fields[1:] if x.startswith(b"V")];n=[x[1:] for x in fields[1:] if x.startswith(b"N")]
    need(len(v)==len(n)==1,"uidlist_header")
    vv,nn=number(v[0]),number(n[0]);prior=0;mapping={}
    for i,line in enumerate(body.splitlines(),1):
        if i%1024==0:check(health,deadline)
        a,sep,name=line.partition(b" :");need(sep and name and b"\x00" not in line,"uidlist_row")
        uid=number(a.split(b" ",1)[0]);need(prior<uid<U32,"uid_order");prior=uid
        k=base(name);need(k not in mapping,"duplicate_uid_base");mapping[k]=uid
        need(len(mapping)<=MAX_SEEN,"uidmap_count")
    return vv,max(nn,prior+1),mapping,pin

def historic(c,folder,key):
    """Exact indexed membership, not LIKE full scan. Match both cur/new and
    the exact flag delimiter; foo cannot accidentally match foobar.
    """
    found=[]
    for state in ("cur","new"):
        p=folder+"/"+state+"/"+key
        sql="SELECT rowid,"+",".join(COLS)+" FROM source_index WHERE relative_path=?"
        need(any("INDEX" in z[-1].upper() for z in c.execute("EXPLAIN QUERY PLAN "+sql,(p,))),"path_index")
        found.extend(c.execute(sql,(p,)).fetchmany(3))
        prefix=p+":2,"
        sql="SELECT rowid,"+",".join(COLS)+" FROM source_index WHERE relative_path>=? AND relative_path<? LIMIT 3"
        need(any("INDEX" in z[-1].upper() and "SEARCH" in z[-1].upper() for z in c.execute("EXPLAIN QUERY PLAN "+sql,(prefix,p+":2-"))),"path_range_index")
        found.extend(c.execute(sql,(prefix,p+":2-")).fetchmany(3))
    need(len(found)<=1,"historic_ambiguous")
    return found[0] if found else None

def classify_current(c,folder,state,name,st,uid):
    component(name);key=name.partition(":2,")[0];old=historic(c,folder,key)
    path=folder+"/"+state+"/"+name
    current=[path,folder,key,state,st.st_size,st.st_mtime_ns,st.st_ino,st.st_dev]
    if uid is None:kind="validation_only_unassigned_uid"
    elif not old:kind="new"
    elif list(old[1:])==current:kind="unchanged"
    elif (old[5],old[6],old[7],old[8])==(st.st_size,st.st_mtime_ns,st.st_ino,st.st_dev):kind="metadata_delta"
    else:kind="validation_only_identity_drift"
    return {"classification":kind,"historical_rowid":old[0] if old else None,"row":current,"uid":uid}

def folder_chunks(root,folder,expected_pin,c,cutoff_ns,health,deadline,hint_only=False,first_wave=False):
    """One live iterator per folder. Yields bounded metadata receipts in order.
    If process dies or directory changes, previous receipts remain PARTIAL;
    never claim resumable seek by directory ordinal. No body is opened.
    """
    parts=folder.split("/");need(1<=len(parts)<=2 and all(parts),"folder")
    fd=rootfd(root)
    try:
        for p in parts:
            n=open_dir(fd,p);os.close(fd);fd=n
        check(health,deadline);before=folder_pin(fd);need(before==expected_pin,"folder_pin")
        vv,nn,uids,upin=read_uidmap(fd,health,deadline)
        seen=set();names=0;rows=[];chunknames=0;stats_count=0
        for state in ("new","cur"):
            sfd=open_dir(fd,state)
            try:
                with os.scandir("/proc/self/fd/"+str(sfd)) as entries:
                    for e in entries:
                        name=component(e.name);key=name.partition(":2,")[0]
                        if chunknames%64==0:check(health,deadline)
                        need(key not in seen,"duplicate_live_base");seen.add(key);need(len(seen)<=MAX_SEEN,"seen_cap")
                        names+=1;chunknames+=1
                        # Filename epoch only accelerates a partial hint; full
                        # exact 24h requires stat of all entries in changed dirs.
                        hint=re.match(r"^(\d{9,12})\.",name)
                        take=(not hint_only or (hint is not None and int(hint.group(1))*1000000000>=cutoff_ns-DAY))
                        if take:
                            if first_wave and stats_count>=MAX_CANDIDATES:
                                check(health,deadline);need(folder_pin(fd)==before,"folder_drift")
                                yield {"status":"FOLDER_BOUNDED_PARTIAL","folder":folder,"uidvalidity":vv,"uidnext_lower_bound":nn,"names":chunknames,"stats":stats_count,"selected":rows,"hint_only":hint_only,"global_complete":False}
                                return
                            stats_count+=1
                            st=os.stat(name,dir_fd=sfd,follow_symlinks=False)
                            need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_dev==os.fstat(fd).st_dev,"message_metadata_type")
                            if st.st_mtime_ns>=cutoff_ns:
                                rows.append(classify_current(c,folder,state,name,st,uids.get(os.fsencode(key))))
                        if chunknames>=MAX_NAMES or len(rows)>=MAX_CANDIDATES:
                            check(health,deadline);need(folder_pin(fd)==before,"folder_drift")
                            if first_wave:
                                yield {"status":"FOLDER_BOUNDED_PARTIAL","folder":folder,"uidvalidity":vv,"uidnext_lower_bound":nn,"names":chunknames,"stats":stats_count,"selected":rows,"hint_only":hint_only,"global_complete":False}
                                return
                            yield {"status":"PARTIAL","folder":folder,"uidvalidity":vv,"uidnext_lower_bound":nn,"names":chunknames,"selected":rows,"hint_only":hint_only,"global_complete":False}
                            rows=[];chunknames=0
            finally:os.close(sfd)
        check(health,deadline);need(folder_pin(fd)==before and meta_stat(fd,"dovecot-uidlist",True,"file")==upin,"folder_closure_drift")
        yield {"status":"FOLDER_HINT_PARTIAL" if hint_only else "FOLDER_STABLE_METADATA_COMPLETE","folder":folder,"uidvalidity":vv,
               "uidnext_lower_bound":nn,"names":chunknames,"stats":stats_count,"selected":rows,"total_names":names,"hint_only":hint_only,"global_complete":False}
    finally:os.close(fd)
