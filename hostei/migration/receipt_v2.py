"""Version-2 stable UID receipt contract; synthetic lab only.
Never interprets a UID reference as an Email/id. No real mailbox data.
"""
import hashlib,json,re
from source_stream_contract import require

def key(account,mailbox,validity,uid):
    require(all(re.fullmatch(r"[A-Za-z0-9_-]{1,128}",x) for x in (account,mailbox)),"UID identity")
    require(all(isinstance(x,str) and re.fullmatch(r"[1-9][0-9]{0,9}",x) and int(x)<=4294967295 for x in (validity,uid)),"UID bounds")
    return "imap_"+hashlib.sha256(json.dumps([account,mailbox,validity,uid],separators=(",",":")).encode()).hexdigest()

def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS uid_receipts_v2(
      source_account TEXT NOT NULL, logical_folder TEXT NOT NULL, source_key TEXT NOT NULL,
      target_account TEXT NOT NULL, target_mailbox TEXT NOT NULL,
      uidvalidity TEXT NOT NULL, uid TEXT NOT NULL, receipt_id TEXT NOT NULL,
      PRIMARY KEY(source_account,logical_folder,source_key),
      UNIQUE(target_account,target_mailbox,uidvalidity,uid),
      UNIQUE(receipt_id))""")
    db.commit()

def assert_legacy_reconciled(db,account):
    # No silent mixing of old JMAP identities with the stable typed ledger.
    require(not db.execute("""SELECT 1 FROM receipts r LEFT JOIN uid_receipts_v2 u
      ON r.account=u.source_account AND r.logical_folder=u.logical_folder AND r.source_key=u.source_key
      WHERE r.account=? AND r.state='verified' AND
      (u.receipt_id IS NULL OR u.receipt_id<>r.destination_id) LIMIT 1""",(account,)).fetchone(),"legacy receipts require audited mapping before v2")

def verify(row,entry,account):
    require(set(row)=={"ref","destinationId","sha256","size","receiptType","mailboxId","uidvalidity","uid"},"v2 receipt shape")
    require(row["receiptType"]=="imap-uid-v2" and row["mailboxId"]==entry["mailboxId"],"v2 receipt type/mailbox")
    require(row["sha256"]==entry["sha256"] and row["size"]==entry["size"] and row["ref"]==entry["ref"],"v2 source proof")
    require(row["destinationId"]==key(account,row["mailboxId"],row["uidvalidity"],row["uid"]),"v2 tuple proof")
    return row

def record(db,source,entry,row,account):
    verified=verify(row,entry,account)
    db.execute("INSERT INTO uid_receipts_v2 VALUES(?,?,?,?,?,?,?,?)",(source[0],source[1],source[2],account,verified["mailboxId"],verified["uidvalidity"],verified["uid"],verified["destinationId"]))

def selftest():
    import sqlite3
    from indexed_jmap_runner import schema as legacy_schema
    db=sqlite3.connect(":memory:");legacy_schema(db);schema(db)
    db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",("a","a","old","jmap-old",10,1,"0"*64,"{}","verified"))
    try:assert_legacy_reconciled(db,"a")
    except Exception:pass
    else:raise RuntimeError("legacy receipt allowed")
    ent={"ref":"1"*64,"sha256":"2"*64,"size":10,"mailboxId":"b"}
    row={"ref":ent["ref"],"sha256":ent["sha256"],"size":10,"mailboxId":"b","receiptType":"imap-uid-v2","uidvalidity":"10","uid":"20","destinationId":key("a","b","10","20")}
    verify(row,ent,"a")
    for bad in ({**row,"uid":"21"},{**row,"receiptType":"jmap"},{**row,"mailboxId":"other"},{**row,"sha256":"0"*64}):
        try:verify(bad,ent,"a")
        except Exception:pass
        else:raise RuntimeError("tampered v2 proof accepted")
    record(db,("a","a","one"),ent,row,"a")
    try:record(db,("a","a","two"),ent,row,"a")
    except sqlite3.IntegrityError:pass
    else:raise RuntimeError("duplicate target UID admitted")
    print("PASS v2 legacy rejection, tampered UID/type/mailbox/hash and duplicate destination tuple")

if __name__=="__main__":selftest()
