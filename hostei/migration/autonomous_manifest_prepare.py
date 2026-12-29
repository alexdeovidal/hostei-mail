"""Private manifest derivation for a clean, role-exact two-account snapshot.
No CLI or transfer. Caller supplies reviewed source adapter and journal.
New delta is not in snapshot; selected Spam or unsupported rows fail closed.
"""
import hashlib,os,json,pathlib,stat
from source_stream_contract import require,open_path,verify_meta
from autonomous_manifest_lab import digest_row
from dual_window_scheduler import bounded_plan,MIB
def derive(window,lanes,expected_count,expected_bytes,expected_by_lane):
    require(type(lanes)==list and len(lanes)==2 and len(expected_by_lane)==2,"two lanes")
    output={"windowId":window,"lanes":[]};total=0;size=0;accounts=set();targets=set()
    for n,lane in enumerate(lanes):
        require(set(lane)=={"account","accountId","source","journal","boxes","custom"},"scope")
        a=lane["account"];aid=lane["accountId"];require(a not in accounts and aid not in targets,"distinct account")
        accounts.add(a);targets.add(aid);src=lane["source"];j=lane["journal"];boxes=lane["boxes"];custom=lane["custom"]
        cursor=0;out=[];lane_bytes=0
        while True:
            p=bounded_plan(src,j,a,boxes,custom,cursor,128,30*MIB)
            require(all(v==0 for k,v in p["deferred"].items() if k not in ("verified","budget_wait")),"unhandled source exclusion")
            if not p["ids"]:
                if p["end"]:break
                require(p["next_cursor"]>cursor,"no eligible progress");cursor=p["next_cursor"];continue
            require(p["next_cursor"]>cursor,"cursor drift")
            for rid in p["ids"]:
                row=src.row(rid)
                require(row[1]!=a+"/.Spam","canonical Spam not in clean manifest")
                with open_path(src.root,row[0]) as f:require(verify_meta(os.fstat(f.fileno()),row),"source delta drift")
                out.append({"id":rid,"bytes":row[4],"rowSha256":digest_row(row)})
                lane_bytes+=row[4]
                require(total+len(out)<=expected_count and size+lane_bytes<=expected_bytes,"approved immutable cap")
            cursor=p["next_cursor"]
        require((len(out),lane_bytes)==tuple(expected_by_lane[n]),"lane differs from preflight")
        output["lanes"].append({"accountDigest":hashlib.sha256(aid.encode()).hexdigest(),"rows":out});total+=len(out);size+=lane_bytes
    require((total,size)==(expected_count,expected_bytes),"manifest differs from preflight")
    return output
def save_once(path,manifest):
    p=pathlib.Path(path);require(p.is_absolute() and p.parent.resolve()==p.parent,"manifest path")
    s=p.parent.stat();require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,"private persistent directory")
    require(not any(p.parent==q or q in p.parent.parents for q in map(pathlib.Path,("/tmp","/dev/shm","/run"))),"manifest persistent")
    raw=json.dumps(manifest,sort_keys=True,separators=(",",":")).encode();require(0<len(raw)<=8*1024*1024,"manifest size")
    fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        while raw:
            n=os.write(fd,raw);require(n>0,"manifest write");raw=raw[n:]
        os.fsync(fd);d=os.open(p.parent,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
    finally:os.close(fd)
