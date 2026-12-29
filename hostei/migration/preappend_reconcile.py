"""Audit pre-APPEND rejection; NEVER use on an ambiguous APPEND.
Only for an originally empty mailbox, confirmed empty after failure, with ingress
stopped before local SQLite transactions. Operator must preserve independent
post-failure readback and match source and destination proof digests; no secret
or MIME is printed. Archived pending records remain permanently available.
"""
import hashlib,hmac,json,re,sqlite3,time
def need(ok):
    if not ok: raise ValueError("reconciliation refused")
def canonical(x): return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True)
def digest(rows):
    rows=sorted(rows)
    need(1<=len(rows)<=128 and len({x[0] for x in rows})==len(rows))
    need(all(re.fullmatch("[a-f0-9]{64}",r) and re.fullmatch("[a-f0-9]{64}",s) and type(n)==int and 0<n<=50_000_000 for r,s,n in rows))
    return hashlib.sha256(canonical(rows).encode()).hexdigest()
def source_rows(db,account,refkey):
    need(type(refkey)==bytes and len(refkey)==32)
    raw=db.execute("SELECT account,logical_folder,source_key,destination_id,size,stamp,sha,keywords,state FROM receipts WHERE account=? AND state='pending' ORDER BY logical_folder,source_key",(account,)).fetchall()
    need(raw and all(x[3] is None for x in raw))
    rows=[(hmac.new(refkey,json.dumps((x[0],x[1],x[2]),separators=(",",":"),ensure_ascii=True).encode(),hashlib.sha256).hexdigest(),x[6],x[4]) for x in raw]
    return raw,digest(rows)
def target_rows(db,aid):
    raw=db.execute("SELECT account,ref,meta,destination,state FROM envelope WHERE account=? AND state='pending' ORDER BY ref",(aid,)).fetchall()
    need(raw and all(x[3] is None for x in raw))
    need(db.execute("SELECT count(*) FROM imap_receipt WHERE account=?",(aid,)).fetchone()[0]==0)
    need(db.execute("SELECT count(*) FROM envelope WHERE account=? AND state<>'pending'",(aid,)).fetchone()[0]==0)
    rows=[]
    for x in raw:
        e=json.loads(x[2]);need(e["ref"]==x[1]);rows.append((x[1],e["sha256"],e["size"]))
    return raw,digest(rows)
def guard(proof,expected):
    need(set(proof)=={"reason","before_count","after_count","folder_counts","append_receipts","ingress_stopped","digest"})
    need(proof["reason"]=="verified TLS pin rejection before IMAP auth")
    need(proof["before_count"]==proof["after_count"]==proof["append_receipts"]==0)
    need(type(proof["folder_counts"])==list and len(proof["folder_counts"])>0 and all(type(x)==int and x==0 for x in proof["folder_counts"]))
    need(proof["ingress_stopped"] is True and proof["digest"]==expected)
def archive(db,side,account,proof,refkey=None):
    need(side in ("source","target"))
    with db:
        db.execute("BEGIN IMMEDIATE")
        raw,expected=source_rows(db,account,refkey) if side=="source" else target_rows(db,account)
        guard(proof,expected)
        db.execute("CREATE TABLE IF NOT EXISTS preappend_reconciliation (created INTEGER,side TEXT,account TEXT,proof TEXT,records TEXT,PRIMARY KEY(side,account,proof))")
        db.execute("INSERT INTO preappend_reconciliation VALUES(?,?,?,?,?)",(int(time.time()),side,account,canonical(proof),canonical(raw)))
        table="receipts" if side=="source" else "envelope"
        cur=db.execute("DELETE FROM "+table+" WHERE account=? AND state='pending'",(account,))
        need(cur.rowcount==len(raw))
    return len(raw)
