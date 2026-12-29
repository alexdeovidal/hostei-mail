"""Synthetic/explicitly authorized source envelope sender. No persistent MIME.
All paths derive from validated source index; all receipts use existing journal.
The trusted target verifies every message via actual local JMAP before response.
"""
import hashlib,hmac,json,os,re,struct
from source_stream_contract import BLOCK,open_path,verify_meta,require
from indexed_jmap_runner import DigestReader,keywords,stamp
MAX_COUNT=128;MAX_TOTAL=64*1024*1024;MAX_MANIFEST=256*1024;MAX_MIME=50_000_000
def digest_file(source,row):
    with open_path(source.root,row[0]) as f:
        s=os.fstat(f.fileno());require(verify_meta(s,row),"source stat")
        r=DigestReader(f,row[4])
        while r.read(BLOCK):pass
        e=os.fstat(f.fileno());require(verify_meta(e,row) and s.st_ctime_ns==e.st_ctime_ns,"source drift")
        return r.sha.hexdigest()
def send_new(db,source,ids,client,boxids,custom,ref_key,protocol_version=None):
    require(type(ref_key)==bytes and len(ref_key)==32,"reference key must be protected and stable per migration")
    require(1<=len(ids)<=MAX_COUNT and len(set(ids))==len(ids),"batch bounds")
    require(protocol_version in (None,1,2),'unsupported protocol version')
    v2=protocol_version==2 or (protocol_version is None and os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('HOSTEI_FIXTURE_UIDREADBACK')=='true')
    if v2:
        import receipt_v2
        receipt_v2.schema(db)
    records=[];rows=[];total=0;accounts=set()
    for rid in ids:
        row=source.row(rid);p,folder,key,state,size,ns,*_=row;account=p.split("/")[0];accounts.add(account)
        require(len(accounts)==1 and folder in boxids and 0<size<=MAX_MIME,"single account/size/domain mapping")
        if v2 and not records:receipt_v2.assert_legacy_reconciled(db,account)
        total+=size;require(total<=MAX_TOTAL,"batch total over limit")
        kw=keywords(p.split("/")[-1],custom.get(folder,{}))
        require(not db.execute("SELECT 1 FROM receipts WHERE account=? AND logical_folder=? AND source_key=?",(account,folder,key)).fetchone(),"existing/pending receipt")
        sha=digest_file(source,row)
        ref=hmac.new(ref_key,json.dumps([account,folder,key],separators=(",",":"),ensure_ascii=True).encode(),hashlib.sha256).hexdigest()
        record={"ref":ref,"sha256":sha,"size":size,"mailboxId":boxids[folder],"keywords":kw,"receivedAt":stamp(ns)}
        records.append(record);rows.append((row,account))
    manifest=json.dumps({"version":2 if v2 else 1,"accountId":client.aid,"records":records},separators=(",",":"),ensure_ascii=True).encode()
    require(0<len(manifest)<=MAX_MANIFEST and len({x["ref"] for x in records})==len(records),"manifest bounds")
    with db:
        for (row,account),e in zip(rows,records):
            db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",(account,row[1],row[2],None,row[4],row[5],e["sha256"],json.dumps(e["keywords"],sort_keys=True),"pending"))
    conn=client.connection()
    try:
        conn.putrequest("POST","/migration/envelope",skip_host=True)
        conn.putheader("Host",client.hostname+":"+str(client.port));conn.putheader("Authorization",client.auth)
        conn.putheader("Content-Type","application/vnd.hostei.mail-envelope");conn.putheader("Content-Length",str(4+len(manifest)+total));conn.endheaders()
        conn.send(struct.pack(">I",len(manifest)));conn.send(manifest)
        for (row,_),e in zip(rows,records):
            with open_path(source.root,row[0]) as f:
                s=os.fstat(f.fileno());require(verify_meta(s,row),"source stat")
                r=DigestReader(f,row[4])
                while True:
                    b=r.read(BLOCK)
                    if not b:break
                    conn.send(b)
                fin=os.fstat(f.fileno());require(verify_meta(fin,row) and s.st_ctime_ns==fin.st_ctime_ns and r.sha.hexdigest()==e["sha256"],"source changed during transfer")
        response=conn.getresponse();require(response.status==200,"remote batch failed; pending must be reconciled")
        data=response.read(MAX_MANIFEST+1);require(len(data)<=MAX_MANIFEST,"receipt too large")
        result=json.loads(data)
        require(set(result)=={"verified"} and len(result["verified"])==len(records),"incomplete receipts")
        v={x["ref"]:x for x in result["verified"]}
        require(set(v)=={e["ref"] for e in records},"receipt identity")
        mids=set()
        for e in records:
            x=v[e["ref"]]
            if v2:receipt_v2.verify(x,e,client.aid)
            else:require(set(x)=={"ref","destinationId","sha256","size"} and x["sha256"]==e["sha256"] and x["size"]==e["size"] and re.fullmatch(r"[A-Za-z0-9_-]+",x["destinationId"]),"receipt mismatch")
            mids.add(x["destinationId"])
        require(len(mids)==len(records),"duplicate destination IDs")
        with db:
            for (row,account),e in zip(rows,records):
                if v2:receipt_v2.record(db,(account,row[1],row[2]),e,v[e["ref"]],client.aid)
                db.execute("UPDATE receipts SET destination_id=?,state='verified' WHERE account=? AND logical_folder=? AND source_key=?",(v[e["ref"]]["destinationId"],account,row[1],row[2]))
        return len(records),total
    finally:conn.close()
