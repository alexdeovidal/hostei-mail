"""Plan bounded new-only source batches. Protected config is generated locally;
never embed production hostnames or token values in Git. Python 3.6 compatible.
This wrapper requires an independently reviewed deployment and approved channel.
The checked-in Source adapter is synthetic-only; production requires the exact
locally reviewed domain-pinned adapter. Do not remove that guard in deployments.
"""
import json,os,re,sqlite3,stat,sys,time
from source_stream_contract import Source,require
from envelope_sender import send_new,MAX_COUNT,MAX_TOTAL,MAX_MIME
from indexed_jmap_runner import schema,keywords
from pinned_https_jmap import PinnedJmap
def private_read(path,max_bytes=1024*1024):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        s=os.fstat(fd);require(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and s.st_size<=max_bytes,"unsafe protected config")
        with os.fdopen(fd,"rb",closefd=False) as f:
            b=f.read(max_bytes+1);require(len(b)<=max_bytes,"config size");return b
    finally:os.close(fd)
def plan(index,journal,account,cursor,count=128,byte_cap=MAX_TOTAL):
    require(1<=count<=MAX_COUNT and MAX_MIME<=byte_cap<=MAX_TOTAL,"batch bounds")
    require(re.fullmatch(r"[A-Za-z0-9_.+@-]+",account) is not None,"invalid account selector")
    require(not journal.execute("SELECT 1 FROM receipts WHERE account=? AND state<>'verified' LIMIT 1",(account,)).fetchone(),"unreconciled prior receipt")
    chosen=[];used=0;last=cursor;oversize=0;existing=0
    # Keyset cursor and fixed fetch bounds. No source body or path returned in log.
    rows=index.execute("SELECT rowid,logical_folder,message_key,size_bytes FROM source_index WHERE rowid>? AND substr(relative_path,1,?)=? ORDER BY rowid LIMIT 2048",(cursor,len(account)+1,account+"/")).fetchall()
    for rid,folder,key,size in rows:
        prior=journal.execute("SELECT state FROM receipts WHERE account=? AND logical_folder=? AND source_key=?",(account,folder,key)).fetchone()
        if prior:
            require(prior[0]=="verified","unreconciled receipt");existing+=1;last=rid;continue
        if size>MAX_MIME:
            oversize+=1;last=rid;continue
        require(0<size,"empty source message must be reviewed separately")
        if len(chosen)>=count or used+size>byte_cap:break
        chosen.append(rid);used+=size;last=rid
    return chosen,last,used,oversize,existing,len(rows)
def main():
    require(len(sys.argv)==2 and os.geteuid()==0,"root-only protected configuration")
    c=json.loads(private_read(sys.argv[1]))
    require(set(c)=={"root","domain","index","journal","account","accountId","tokenFile","ca","hostname","port","peer","boxes","custom","refKey","maxBatches","maxSeconds","maxItems","maxBytes"},"config shape")
    root=os.path.realpath(c["root"]);require(root==c["root"] and os.path.basename(root)==c["domain"],"root/domain mismatch")
    # In production operator pins exact root/domain plus independently verified destination.
    source=Source(root,c["index"],c["domain"],{c["account"]}) # production adapter must be explicitly pinned to this exact domain
    idx=sqlite3.connect("file:"+c["index"]+"?mode=ro",uri=True)
    jfd=os.open(c["journal"],os.O_RDWR|os.O_NOFOLLOW)
    try:
        st=os.fstat(jfd);require(st.st_uid==0 and not st.st_mode&0o077 and stat.S_ISREG(st.st_mode),"journal permissions")
    finally:os.close(jfd)
    j=sqlite3.connect(c["journal"]);schema(j)
    secret=json.loads(private_read(c["tokenFile"],4096));require(set(secret)=={"id","secret"} and secret["id"]==c["accountId"],"token identity")
    ref=private_read(c["refKey"],32);require(len(ref)==32,"reference key size")
    client=PinnedJmap(c["hostname"],c["port"],c["peer"],c["ca"],c["accountId"],secret["secret"])
    dest={x["id"] for x in client.call("Mailbox/get",{})["list"]};require(set(c["boxes"].values())<=dest and len(set(c["boxes"].values()))==len(c["boxes"]),"mailbox mapping mismatch")
    require(type(c["maxBatches"])==int and 1<=c["maxBatches"]<=500 and type(c["maxSeconds"])==int and 1<=c["maxSeconds"]<=1800,"job window")
    count=total=deferred=existing=cursor=0;started=time.monotonic();batches=0
    while batches<c["maxBatches"] and time.monotonic()-started<c["maxSeconds"]:
        ids,next_cursor,size,large,old,row_count=plan(idx,j,c["account"],cursor,c["maxItems"],c["maxBytes"])
        deferred+=large;existing+=old
        if ids:
            # Validate every selected flag/folder before reserving any source receipt.
            for rid in ids:
                r=source.row(rid);require(r[1] in c["boxes"],"missing folder mapping")
                keywords(r[0].split("/")[-1],c["custom"].get(r[1],{}))
            n,m=send_new(j,source,ids,client,c["boxes"],c["custom"],ref);require(n==len(ids) and m==size,"batch totals")
            count+=n;total+=m;batches+=1
            print("VERIFIED_MESSAGES",count,"VERIFIED_BYTES",total,"SECONDS",round(time.monotonic()-started,2),flush=True)
        if next_cursor==cursor or row_count==0:break
        cursor=next_cursor
    print("JOB_VERIFIED",count,"BYTES",total,"EXISTING",existing,"OVERSIZE_DEFERRED",deferred,"BATCHES",batches,flush=True)
if __name__=="__main__":
    try:main()
    except BaseException:
        # No traceback, filenames, protocol bodies, secret or message content in logs.
        print("MIGRATION_STOPPED_RECONCILE_PENDING",flush=True);sys.exit(1)
