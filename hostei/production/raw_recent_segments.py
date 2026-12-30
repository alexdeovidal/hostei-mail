"""Immutable rowid-segment metadata planner; no production defaults or writes
on source. Each missing range is a bounded PK lookup, not a whole-table sort.
Controller must use authenticated encrypted transport and encrypted receipt
storage. Only selected rows are returned; all other paths stay on source.
"""
import hashlib
import json
import os
import sqlite3
import stat
import time
import re

MAX_ROWS=8192
MAX_OUTPUT=4*1024*1024
MAX_OBJECT=50*1024*1024
V4_CAP=30*1024*1024
COLS=("relative_path","logical_folder","message_key","storage_state","size_bytes","mtime_ns","inode","device")

class Hold(Exception):pass
def need(x,k):
    if not x:raise Hold(k)
def canonical(x):return json.dumps(x,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode("ascii")
def sha(x):return hashlib.sha256(canonical(x)).hexdigest()
def row_digest(row):
    # Exact previous autonomous_manifest_lab.digest_row.
    return hashlib.sha256(json.dumps(list(row),ensure_ascii=True,separators=(",",":")).encode("utf8")).hexdigest()

def stat_pin(path):
    s=os.lstat(path)
    need(os.path.isabs(path) and os.path.realpath(path)==path and stat.S_ISREG(s.st_mode) and
         s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_nlink==1 and 0<s.st_size<=300000000,"index_scope")
    need(not any(os.path.exists(path+x) for x in ("-wal","-shm","-journal")),"index_sidecar")
    return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns]

def db_open(path):
    # URI path must be simple; no query injection or alternate file.
    import re
    need(re.fullmatch(r"/[A-Za-z0-9_./-]+",path) is not None,"index_uri")
    c=sqlite3.connect("file:"+path+"?mode=ro&immutable=1",uri=True,timeout=.1)
    c.execute("PRAGMA query_only=ON");c.execute("PRAGMA temp_store=MEMORY")
    return c

def identify(path,c,whitelist,snapshot_cutoff,now_cutoff,chunk=MAX_ROWS,retired=()):
    need(isinstance(whitelist,(list,tuple)) and whitelist and len(whitelist)<=23 and
         len(set(whitelist))==len(whitelist),"whitelist")
    need(isinstance(retired,(list,tuple)) and len(set(retired))==len(retired) and not set(whitelist).intersection(retired),"retired_scope")
    need(type(chunk) is int and 1<=chunk<=MAX_ROWS,"chunk")
    fields=[r[1] for r in c.execute("PRAGMA table_info(source_index)")]
    need(tuple(fields)==COLS,"schema")
    meta=c.execute("SELECT started_utc,completed_utc,indexed_count,source_bytes,largest_file,raced_files,status FROM checkpoint LIMIT 2").fetchall()
    need(len(meta)==1,"snapshot")
    first=c.execute("SELECT rowid FROM source_index ORDER BY rowid ASC LIMIT 1").fetchone()
    last=c.execute("SELECT rowid FROM source_index ORDER BY rowid DESC LIMIT 1").fetchone()
    need(first and last and first[0]>0 and last[0]>=first[0],"rowid_bounds")
    need(type(snapshot_cutoff) is int and type(now_cutoff) is int and snapshot_cutoff==meta[0][1] and now_cutoff>=snapshot_cutoff,"cutoffs")
    ddl=c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='source_index'").fetchone()
    need(ddl and isinstance(ddl[0],str),"ddl")
    p={"schema":1,"stat":stat_pin(path),"checkpoint_sha256":sha(list(meta[0])),"ddl_sha256":sha(ddl[0]),"first":first[0],"last":last[0],
       "source_count":meta[0][2],"source_bytes":meta[0][3],"snapshot_cutoff":snapshot_cutoff,"now_cutoff":now_cutoff,
       "whitelist_sha256":sha(sorted(whitelist)),"retired_sha256":sha(sorted(retired)),"chunk":chunk}
    return p

def segment(path,plan,whitelist,start,health,deadline,retired=()):
    """No DB lock/writes, no unbounded cursor. A guard failure returns no result.
    A new segment must be scheduled only after controller verifies prior chain.
    """
    need(type(start) is int and plan["first"]<=start<=plan["last"] and (start-plan["first"])%plan["chunk"]==0,"range")
    stop=min(start+plan["chunk"]-1,plan["last"])
    need(time.monotonic()<deadline and health() is True,"initial_health")
    need(stat_pin(path)==plan["stat"],"index_drift")
    wl=set(whitelist);ret=set(retired);need(sha(sorted(wl))==plan["whitelist_sha256"] and sha(sorted(ret))==plan["retired_sha256"],"whitelist_drift")
    c=db_open(path)
    try:
        need(identify(path,c,whitelist,plan["snapshot_cutoff"],plan["now_cutoff"],plan["chunk"],retired)==plan,"plan_drift")
        sql="SELECT rowid,"+",".join(COLS)+" FROM source_index WHERE rowid>=? AND rowid<=?"
        qp=c.execute("EXPLAIN QUERY PLAN "+sql,(start,stop)).fetchall()
        need(any("INTEGER PRIMARY KEY" in r[-1].upper() for r in qp) and not any("TEMP" in r[-1].upper() for r in qp),"pk_range")
        def progress():
            try:return 0 if time.monotonic()<deadline and health() is True else 1
            except Exception:return 1
        c.set_progress_handler(progress,10000)
        selected=[];deferred_v4=0;summary={k:[0,0,0,0] for k in ("snapshot_24h","snapshot_7d","current_24h","current_7d")}
        windows={"snapshot_24h":(plan["snapshot_cutoff"]-86400,plan["snapshot_cutoff"]),
                 "snapshot_7d":(plan["snapshot_cutoff"]-604800,plan["snapshot_cutoff"]),
                 "current_24h":(plan["now_cutoff"]-86400,plan["now_cutoff"]),
                 "current_7d":(plan["now_cutoff"]-604800,plan["now_cutoff"])}
        prev=start-1;count=0;total=0;retired=0;unknown=0;digest=hashlib.sha256()
        try:
            for line in c.execute(sql,(start,stop)):
                rid=line[0];row=line[1:]
                need(prev<rid<=stop and len(row)==8,"rowid_order");prev=rid
                pathval,folder,key,state,size,mtime,ino,dev=row
                need(isinstance(pathval,str) and isinstance(folder,str) and state in ("new","cur") and
                     type(size) is int and size>=0 and type(mtime) is int and mtime>=0,"row_schema")
                parts=pathval.split("/")
                need(len(parts)>=3 and all(x not in ("",".","..") for x in parts) and "/".join(parts[:-2])==folder and parts[-2]==state and parts[-1].partition(":2,")[0]==key,"path_scope")
                rd=row_digest(row);digest.update(canonical([rid,rd])+b"\n")
                count+=1;total+=size;need(count<=MAX_ROWS,"chunk_size")
                acct=parts[0]
                if acct not in wl:
                    if acct in ret:retired+=1
                    else:unknown+=1
                    continue
                for k,(a,b) in windows.items():
                    if a*1000000000<=mtime<=b*1000000000:
                        z=summary[k];z[0]+=1;z[1]+=size
                        if size>MAX_OBJECT:z[2]+=1;z[3]+=size
                lo,hi=windows["snapshot_24h"]
                if lo*1000000000<=mtime<=hi*1000000000:
                    if 0<size<=V4_CAP:selected.append({"id":rid,"bytes":size,"rowSha256":rd,"row":list(row)})
                    else:deferred_v4+=1
        except sqlite3.OperationalError:raise Hold("range_aborted")
        need(unknown==0,"unexpected_account")
        need(time.monotonic()<deadline and health() is True and stat_pin(path)==plan["stat"],"final_health_or_drift")
        out={"schema":1,"plan_sha256":sha(plan),"start":start,"end":stop,"records":count,"bytes":total,
             "all_rows_sha256":digest.hexdigest(),"retired_excluded":retired,"deferred_v4":deferred_v4,"recent":summary,"selected":selected}
        need(len(canonical(out))<=MAX_OUTPUT,"selection_cap")
        return out
    finally:c.close()

class Chain:
    """Controller receipt chain. Caller encrypts full segment bytes to custody
    and persists immutably before adopting. Only range/counters/digests visible.
    Test fake sink is never a production encryption implementation.
    """
    def __init__(self,plan,receipts=()):
        self.plan=plan;self.entries=[];self.next=plan["first"]
        for x in receipts:self._adopt_receipt(x)
    def _adopt_receipt(self,r):
        fields={"schema","plan_sha256","start","end","records","bytes","payload_sha256","ciphertext_sha256","previous_sha256","receipt_sha256"}
        need(set(r)==fields and r["schema"]==1 and r["plan_sha256"]==sha(self.plan) and r["start"]==self.next and
             r["end"]==min(r["start"]+self.plan["chunk"]-1,self.plan["last"]) and 0<=r["records"]<=self.plan["chunk"] and r["bytes"]>=0,"receipt_scope")
        need(all(isinstance(r[k],str) and re.fullmatch(r"[0-9a-f]{64}",r[k]) for k in ("plan_sha256","payload_sha256","ciphertext_sha256","previous_sha256","receipt_sha256")),"receipt_digest")
        need(r["previous_sha256"]==(self.entries[-1]["receipt_sha256"] if self.entries else "0"*64),"receipt_chain")
        need(r["receipt_sha256"]==sha({k:v for k,v in r.items() if k!="receipt_sha256"}),"receipt_sha")
        self.entries.append(r);self.next=r["end"]+1
    def adopt(self,seg,encrypt_persist,receipt_persist):
        need(seg["plan_sha256"]==sha(self.plan) and seg["start"]==self.next and seg["end"]==min(self.next+self.plan["chunk"]-1,self.plan["last"]),"segment_replay")
        raw=canonical(seg);need(len(raw)<=MAX_OUTPUT,"selection_cap")
        # Source authenticated segment payload; controller validates selected identities again.
        ids=[x.get("id") for x in seg["selected"]]
        need(ids==sorted(set(ids)),"selected_order")
        for x in seg["selected"]:
            need(set(x)=={"id","bytes","rowSha256","row"} and seg["start"]<=x["id"]<=seg["end"] and
                 x["rowSha256"]==row_digest(x["row"]) and x["bytes"]==x["row"][4] and 0<x["bytes"]<=V4_CAP,"selected_digest")
        ciphertext_sha=encrypt_persist(seg["start"],raw)
        need(isinstance(ciphertext_sha,str) and re.fullmatch(r"[0-9a-f]{64}",ciphertext_sha),"ciphertext_receipt")
        r={"schema":1,"plan_sha256":sha(self.plan),"start":seg["start"],"end":seg["end"],
           "records":seg["records"],"bytes":seg["bytes"],"payload_sha256":hashlib.sha256(raw).hexdigest(),
           "ciphertext_sha256":ciphertext_sha,"previous_sha256":self.entries[-1]["receipt_sha256"] if self.entries else "0"*64}
        r["receipt_sha256"]=sha(r)
        need(receipt_persist(r) is True,"receipt_persist")
        self._adopt_receipt(r);return r
    def complete(self):
        need(self.next==self.plan["last"]+1 and sum(x["records"] for x in self.entries)==self.plan["source_count"] and
             sum(x["bytes"] for x in self.entries)==self.plan["source_bytes"],"closure_count")
        return True
