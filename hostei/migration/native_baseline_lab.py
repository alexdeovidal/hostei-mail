"""Post-MX frozen identity gate, synthetic integration only.
No new gateway methods, credentials, source/target writes or receipt fabrication.
Native classification and local exact UID readback require independent custody.
"""
import collections,hashlib,json,re,time
from source_stream_contract import require
from receipt_v2 import key as v2_key
from indexed_jmap_runner import stamp

MAX_IDS=10000
MAX_FOLDERS=256
MAX_RECEIPTS=2048
PAGE=128

def canonical(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def digest(x):return hashlib.sha256(canonical(x)).hexdigest()
def is_sha(x):return isinstance(x,str) and re.fullmatch(r"[a-f0-9]{64}",x) is not None
def jid(x):return isinstance(x,str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}",x) is not None

def receipt_rows(j,account,aid,boxes):
    """Read exact v2 receipt tuples only; do not reinterpret UID hash as Email/id."""
    require(not j.execute("SELECT 1 FROM receipts WHERE account=? AND (state IS NULL OR state!='verified') LIMIT 1",(account,)).fetchone(),"pending source receipt")
    sql="""SELECT r.logical_folder,r.destination_id,r.size,r.stamp,r.sha,r.keywords,u.target_account,u.target_mailbox,u.uidvalidity,u.uid,u.receipt_id
           FROM receipts r LEFT JOIN uid_receipts_v2 u ON r.account=u.source_account AND r.logical_folder=u.logical_folder AND r.source_key=u.source_key
           WHERE r.account=? AND r.state='verified' ORDER BY r.logical_folder,r.source_key LIMIT ?"""
    out=[];seen=set()
    for f,ref,n,ns,sha,kw,ta,mb,uv,uid,ref2 in j.execute(sql,(account,MAX_RECEIPTS+1)):
        require(f in boxes and ta==aid and mb==boxes[f] and ref==ref2 and ref==v2_key(ta,mb,uv,uid),"unreconciled UID receipt")
        require(type(n) is int and 0<n<=50_000_000 and type(ns) is int and ns>=0 and is_sha(sha) and ref not in seen,"receipt metadata")
        k=json.loads(kw);require(type(k) is dict and all(isinstance(a,str) and a and v is True for a,v in k.items()),"receipt keywords")
        seen.add(ref)
        out.append({"targetAccount":aid,"mailboxId":mb,"uidvalidity":uv,"uid":uid,"receiptId":ref,"size":n,"sha256":sha,"receivedAt":stamp(ns),"keywords":k})
        require(len(out)<=MAX_RECEIPTS,"receipt verification cap")
    return sorted(out,key=lambda x:x["receiptId"])

def readback_expected(aid,rows):
    return {"schema":1,"targetAccount":aid,"receiptSetSha256":digest(rows),"verified":len(rows),"missing":0,"changed":0,"unresolvedGateway":0}
def verify_readback(callback,aid,rows,guard):
    require(callable(callback),"independent local UID readback required")
    guard()
    # Callback must authenticate target-local ledger and verify exact UID,
    # UIDVALIDITY, wire SHA, size, date/flags on local IMAP; never self attest.
    require(callback(rows)==readback_expected(aid,rows),"UID readback unresolved")
    guard()

def mailboxes(client,guard):
    guard();r=client.call("Mailbox/get",{"properties":["id","totalEmails"]})
    require(type(r) is dict and r.get("accountId")==client.aid and isinstance(r.get("state"),str) and type(r.get("list")) is list and not r.get("notFound"),"mailbox snapshot")
    require(0<len(r["list"])<=MAX_FOLDERS,"folder cap")
    out={}
    for x in r["list"]:
        require(type(x) is dict and jid(x.get("id")) and type(x.get("totalEmails")) is int and 0<=x["totalEmails"]<=MAX_IDS and x["id"] not in out,"folder identity/count")
        out[x["id"]]=x["totalEmails"]
    require(sum(out.values())<=MAX_IDS,"mailbox identity cap")
    return r["state"],out

def snapshot(client,guard):
    """Read-only exact folder membership: stable paginated queryState/position,
    exact totals from two surrounding Mailbox/get calls. No bodies/Email/get.
    """
    require(jid(client.aid),"target account")
    before,totals=mailboxes(client,guard);folders=[]
    for mb,n in sorted(totals.items()):
        pos=0;ids=[];seen=set();qs=None
        while True:
            guard()
            r=client.call("Email/query",{"filter":{"inMailbox":mb},"position":pos,"limit":PAGE,"calculateTotal":True})
            require(type(r) is dict and r.get("accountId")==client.aid and type(r.get("queryState")) is str and bool(r["queryState"]),"query identity")
            require(type(r.get("position")) is int and r["position"]==pos and type(r.get("total")) is int and r["total"]==n and type(r.get("ids")) is list,"query count/position")
            if qs is None:qs=r["queryState"]
            require(r["queryState"]==qs and len(r["ids"])<=PAGE and pos+len(r["ids"])<=n,"query state/page")
            require(all(jid(i) and i not in seen for i in r["ids"]) and len(set(r["ids"]))==len(r["ids"]),"duplicate/invalid Email ID")
            ids.extend(r["ids"]);seen.update(r["ids"]);pos+=len(r["ids"])
            if pos==n:break
            require(bool(r["ids"]),"query early end")
        folders.append({"mailboxId":mb,"ids":sorted(ids),"queryState":qs})
    after,counts=mailboxes(client,guard)
    require(before==after and counts==totals,"mailbox changed during snapshot")
    return {"accountId":client.aid,"mailboxState":before,"folders":folders}

def ids_by(snapshot):
    return {x["mailboxId"]:set(x["ids"]) for x in snapshot["folders"]}

def native_spec(spec,pin,aid):
    require(type(spec) is dict and set(spec)=={"schema","targetAccount","folders","evidenceSha256"} and spec["schema"]==1 and spec["targetAccount"]==aid and is_sha(spec["evidenceSha256"]) and is_sha(pin) and digest(spec)==pin,"independent native baseline pin")
    require(type(spec["folders"]) is list and 0<len(spec["folders"])<=MAX_FOLDERS,"native folders")
    native={}
    for f in spec["folders"]:
        require(type(f) is dict and set(f)=={"mailboxId","ids"} and jid(f["mailboxId"]) and f["mailboxId"] not in native and type(f["ids"]) is list and all(jid(i) for i in f["ids"]) and f["ids"]==sorted(set(f["ids"])),"native ID proof")
        native[f["mailboxId"]]=set(f["ids"])
    require(sum(map(len,native.values()))<=MAX_IDS,"native count cap")
    return native

class FrozenNativeBaseline:
    """Created only from separately authorized native identity evidence.
    All previously accepted JMAP identities must remain at every checkpoint.
    Exact new IDs per mailbox must equal verified source receipt delta; an
    independent target-local UID readback is bracketed by unchanged JMAP
    identity/state snapshots, so a native arrival cannot mask a missing UID.
    Any deviation sticky HOLD; no auto-rebase, native inference or retry.
    """
    def __init__(self,client,j,account,boxes,spec,spec_pin,uid_readback,health,deadline):
        require(callable(health) and type(deadline) in (int,float) and time.monotonic()<deadline,"native guard deadline")
        require(type(boxes) is dict and boxes and len(set(boxes.values()))==len(boxes),"mapping")
        self.account=account;self.aid=client.aid;self.boxes=dict(boxes);self.health=health;self.deadline=deadline;self.stopped=False
        self.native=native_spec(spec,spec_pin,self.aid)
        self.guard()
        s1=snapshot(client,self.guard);rows=receipt_rows(j,account,self.aid,boxes)
        verify_readback(uid_readback,self.aid,rows,self.guard)
        s2=snapshot(client,self.guard)
        require(s1==s2 and rows==receipt_rows(j,account,self.aid,boxes),"native preflight drift")
        current=ids_by(s1);expected=collections.Counter(x["mailboxId"] for x in rows)
        require(set(current)==set(self.native) and set(boxes.values())<=set(current),"native folder drift")
        require(all(self.native[k]<=current[k] and len(current[k])-len(self.native[k])==expected[k] for k in current),"unexplained destination identity")
        self.last_ids=current;self.last_rows={x["receiptId"]:x for x in rows}
        self.baseline_sha=digest({"snapshot":s1,"nativeSpecSha256":spec_pin,"receiptSetSha256":digest(rows)})
    def guard(self):
        require(not self.stopped and time.monotonic()<self.deadline and self.health() is True and time.monotonic()<self.deadline,"native baseline stopped")
    def check(self,client,j,account,boxes,uid_readback):
        try:
            self.guard()
            require(account==self.account and client.aid==self.aid and boxes==self.boxes,"native account scope")
            s1=snapshot(client,self.guard);rows=receipt_rows(j,account,self.aid,boxes)
            current=ids_by(s1);by={x["receiptId"]:x for x in rows}
            require(set(current)==set(self.last_ids),"mailbox topology drift")
            require(all(by.get(k)==v for k,v in self.last_rows.items()),"verified receipt removed/changed")
            new=collections.Counter(x["mailboxId"] for k,x in by.items() if k not in self.last_rows)
            require(all(self.last_ids[k]<=current[k] and len(current[k]-self.last_ids[k])==new[k] for k in current),"unexplained native arrival or message loss/move")
            verify_readback(uid_readback,self.aid,rows,self.guard)
            s2=snapshot(client,self.guard)
            require(s1==s2 and rows==receipt_rows(j,account,self.aid,boxes),"concurrent native/receipt drift")
            self.last_ids=current;self.last_rows=by
            return {"verified":len(rows),"native":sum(map(len,self.native.values()))}
        except BaseException:
            self.stopped=True;raise
