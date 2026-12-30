"""Target-local UID evidence adapter for post-cutover native gate.
No new transport/listener/credentials or direct source access. Caller supplies
authorized readonly gateway ledger and existing account-scoped IMAP verifier.
"""
import json,time
from source_stream_contract import require
from native_baseline_lab import canonical,digest,jid,is_sha,MAX_RECEIPTS,readback_expected
from receipt_v2 import key as v2_key

FIELDS={"targetAccount","mailboxId","uidvalidity","uid","receiptId","size","sha256","receivedAt","keywords"}
def prior_pin(aid,ids):return digest({"targetAccount":aid,"receiptIds":sorted(ids)})

def ledger_snapshot(db,aid,rows,prior):
    require(db.execute("PRAGMA query_only").fetchone()==(1,),"read-only gateway ledger required")
    expected={x["receiptId"]:x for x in rows}
    seen=set();out=[]
    q="""SELECT e.ref,e.meta,e.destination,e.state,i.uidvalidity,i.uid
         FROM envelope e LEFT JOIN imap_receipt i ON e.account=i.account AND e.ref=i.ref
         WHERE e.account=? ORDER BY e.ref LIMIT ?"""
    for ref,meta,dest,state,uv,uid in db.execute(q,(aid,MAX_RECEIPTS+1)):
        require(is_sha(ref) and state=="verified" and dest in expected and dest not in seen,"unresolved/unaccounted gateway ledger")
        row=expected[dest]
        require(uv==row["uidvalidity"] and uid==row["uid"] and dest==v2_key(aid,row["mailboxId"],uv,uid),"gateway UID proof")
        e=json.loads(meta)
        require(type(e) is dict and set(e)=={"ref","sha256","size","mailboxId","keywords","receivedAt"} and canonical(e).decode("ascii")==meta and e=={"ref":ref,**{k:row[k] for k in ("sha256","size","mailboxId","keywords","receivedAt")}},"gateway metadata proof")
        seen.add(dest);out.append((ref,meta,dest,state,uv,uid))
        require(len(out)<=MAX_RECEIPTS,"gateway ledger bound")
    require(set(expected)==seen|prior,"missing current gateway receipt")
    require(not db.execute("""SELECT 1 FROM imap_receipt i LEFT JOIN envelope e
                ON i.account=e.account AND i.ref=e.ref
                WHERE i.account=? AND e.ref IS NULL LIMIT 1""",(aid,)).fetchone(),"orphan IMAP receipt")
    return out

def attest(db,aid,rows,prior_ids,approved_prior_pin,verify_one,health,deadline):
    """Read-only target-local callback. verify_one(row) must actually perform
    independent exact scoped IMAP EXAMINE/UID FETCH including wire SHA/size,
    date/flags, and UIDVALIDITY; do not merely echo the expected row.
    """
    require(jid(aid) and callable(verify_one) and callable(health) and type(deadline) in (int,float),"local verifier scope")
    require(type(rows) is list and len(rows)<=MAX_RECEIPTS and type(prior_ids) in (list,tuple) and len(set(prior_ids))==len(prior_ids) and is_sha(approved_prior_pin) and prior_pin(aid,prior_ids)==approved_prior_pin,"prior proof pin")
    prior=set(prior_ids);seen=set()
    def guard():require(time.monotonic()<deadline and health() is True and time.monotonic()<deadline,"target verifier stopped")
    guard()
    for row in rows:
        require(type(row) is dict and set(row)==FIELDS and row["targetAccount"]==aid and jid(row["mailboxId"]) and row["receiptId"]==v2_key(aid,row["mailboxId"],row["uidvalidity"],row["uid"]) and row["receiptId"] not in seen,"receipt identity")
        require(type(row["size"]) is int and 0<row["size"]<=50_000_000 and is_sha(row["sha256"]) and isinstance(row["receivedAt"],str) and type(row["keywords"]) is dict,"receipt metadata")
        seen.add(row["receiptId"])
    require(prior<=seen and [r["receiptId"] for r in rows]==sorted(seen),"prior/order drift")
    before=ledger_snapshot(db,aid,rows,prior)
    for row in rows:
        guard();require(verify_one(dict(row)) is True,"local exact UID readback failed")
    guard();require(ledger_snapshot(db,aid,rows,prior)==before,"gateway ledger changed")
    return readback_expected(aid,rows)
