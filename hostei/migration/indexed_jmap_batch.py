"""Bounded multi-import optimization for indexed migration; no production data.
Each upload is streamed from an indexed no-follow file, then one Email/import
and one Email/get cover up to 16 records. Readback wire hashes remain per message.
Pending receipts never auto-retry; partial imports are individually journaled.
"""
import json,os,time
from concurrent.futures import ThreadPoolExecutor
from source_stream_contract import open_path,require
from indexed_jmap_runner import keywords,stamp,upload
MAX_ITEMS=16
MAX_BYTES=128*1024*1024
def batch_new(db,source,ids,client,boxids,custom,workers=1):
    require(type(workers)==int and 1<=workers<=4,"worker bounds")
    require(1<=len(ids)<=MAX_ITEMS and len(set(ids))==len(ids),"batch bounds")
    entries=[];total=0
    for i,rid in enumerate(ids):
        row=source.row(rid);p,folder,key,state,size,ns,*_=row;account=p.split("/")[0]
        total+=size
        require(total<=MAX_BYTES and folder in boxids,"batch bytes/folder")
        kw=keywords(p.split("/")[-1],custom.get(folder,{}))
        require(not db.execute("SELECT 1 FROM receipts WHERE account=? AND logical_folder=? AND source_key=?",(account,folder,key)).fetchone(),"existing/pending receipt: reconcile separately")
        entries.append((str(i),row,account,kw,boxids[folder]))
    req={}
    # Every new intent is durable before any outbound upload. A failed upload
    # leaves pending; it may be safely reconciled as unimported by explicit operator.
    with db:
        for cid,row,account,kw,box in entries:
            db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",(account,row[1],row[2],None,row[4],row[5],None,json.dumps(kw,sort_keys=True),"pending"))
    def upload_one(entry):
        cid,row,account,kw,box=entry
        with open_path(source.root,row[0]) as f:blob,sha=upload(client,f,row)
        return blob,sha
    # Worker threads only stream their own file/socket. All durable SQLite
    # writes and the single import call stay on the owner thread.
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for entry,result in zip(entries,pool.map(upload_one,entries)):
            cid,row,account,kw,box=entry;blob,sha=result
            with db: db.execute("UPDATE receipts SET sha=? WHERE account=? AND logical_folder=? AND source_key=?",(sha,account,row[1],row[2]))
            req[cid]={"blobId":blob,"mailboxIds":{box:True},"keywords":kw,"receivedAt":stamp(row[5])}
    answer=client.call("Email/import",{"emails":req})
    created=answer.get("created") or {}
    # Commit all returned destination IDs even when partial, before failing.
    with db:
        for cid,row,account,kw,box in entries:
            if cid in created:db.execute("UPDATE receipts SET destination_id=? WHERE account=? AND logical_folder=? AND source_key=?",(created[cid]["id"],account,row[1],row[2]))
    require(set(created)==set(req),"partial Email/import; pending receipts retained")
    mids=[created[x[0]]["id"] for x in entries]
    require(len(set(mids))==len(mids),"duplicate destination IDs")
    answer=client.call("Email/get",{"ids":mids,"properties":["id","blobId","mailboxIds","keywords","receivedAt","size"]})
    found={x["id"]:x for x in answer["list"]}
    require(len(found)==len(mids) and set(found)==set(mids) and not answer.get("notFound"),"missing readback metadata")
    def verify_one(entry):
        cid,row,account,kw,box=entry;mid=created[cid]["id"];e=found[mid]
        actual={k.lower():v for k,v in e["keywords"].items() if k.lower() not in ("$hasattachment","$hasnoattachment")}
        require(e["mailboxIds"]=={box:True} and actual==kw and e["receivedAt"]==stamp(row[5]),"metadata mismatch")
        url=client.session["downloadUrl"].replace("{accountId}",client.aid).replace("{blobId}",e["blobId"]).replace("{name}","message.eml").replace("{type}","message%2Frfc822")
        n,h=client.digest_download(url)
        return n,h
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for entry,result in zip(entries,pool.map(verify_one,entries)):
            cid,row,account,kw,box=entry;n,h=result
            expected=db.execute("SELECT sha FROM receipts WHERE account=? AND logical_folder=? AND source_key=?",(account,row[1],row[2])).fetchone()[0]
            require(n==row[4] and h==expected,"wire digest mismatch")
            with db:db.execute("UPDATE receipts SET state='verified' WHERE account=? AND logical_folder=? AND source_key=?",(account,row[1],row[2]))
    return len(ids),total
