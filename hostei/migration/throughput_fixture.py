"""Synthetic-only real Maildir throughput fixture. No live hosts or credentials."""
import base64, collections, hashlib, os, pathlib, random, sqlite3, time
from concurrent.futures import ThreadPoolExecutor
from source_stream_contract import Source
from indexed_jmap_runner import schema
from envelope_job import plan
from envelope_sender import send_new
from jmap_stream_ci import check

def mime(i):
    # Deliberate exact duplicates plus varied deterministic attachments and
    # printable bodies. No real user data. Typical ~100KiB with larger tails.
    n=i-1 if i%31==30 else i
    rng=random.Random(n+100)
    payload_size=768*1024 if n%20==0 else 192*1024 if n%5==0 else 24*1024
    payload=base64.encodebytes(rng.randbytes(payload_size)).replace(b"\n",b"\r\n")
    return (f"From: synthetic@example.org\r\nTo: synthetic@example.org\r\nSubject: Scale fixture {n}\r\nMessage-ID: <scale-{n}@example.org>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=fixture\r\n\r\n"
           "--fixture\r\nContent-Type: text/plain\r\n\r\nSynthetic scale benchmark.\r\n"
           "--fixture\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=synthetic.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n").encode()+payload+b"--fixture--\r\n"

class FixtureLane:
    def __init__(self,p,account,c,boxes,amount):
        root=p/account;root.mkdir()
        idxfile=root/"index.sqlite";idx=sqlite3.connect(idxfile)
        idx.execute("CREATE TABLE checkpoint(domain,status)")
        idx.execute("INSERT INTO checkpoint VALUES('scale.example','INVENTORIED_ONLY')")
        idx.execute("CREATE TABLE source_index(relative_path TEXT PRIMARY KEY,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device)")
        names=[account,account+"/.Nested"]
        for name in names:
            for state in ("new","cur"):(root/name/state).mkdir(parents=True,exist_ok=True)
        sizes=collections.Counter();expected=collections.Counter()
        for i in range(amount):
            folder=names[i%2];state="new" if i%7==0 else "cur"
            key=f"scale-{i:08d}"
            flags="" if state=="new" else ("S","RS","F","Sa","D","")[i%6]
            file=root/folder/state/(key+(":2,"+flags if state=="cur" else ""))
            data=mime(i)
            file.write_bytes(data);stamp=1609459200+i*17;os.utime(file,(stamp,stamp))
            st=file.stat()
            idx.execute("INSERT INTO source_index VALUES(?,?,?,?,?,?,?,?)",(str(file.relative_to(root)),folder,key,state,st.st_size,st.st_mtime_ns,st.st_ino,st.st_dev))
            sizes["bytes"]+=st.st_size;expected[boxes[folder]]+=1
        idx.commit()
        source=Source(root,idxfile,"scale.example",{account})
        journal=sqlite3.connect(root/"receipts.sqlite");schema(journal)
        journal.execute("PRAGMA synchronous=FULL")
        self.account=account;self.client=c;self.boxes=boxes;self.source=source;self.journal=journal;self.idx=idx;self.root=root;self.expected=expected;self.amount=amount;self.cursor=0;self.total=sizes["bytes"];self.closed=False
        self.custom={name:{"a":"fixturetag"} for name in names}
        self.ref=hashlib.sha256(account.encode()).digest()
    def preflight(self):
        self.check_counts()
        return self.client.aid
    def plan(self,n,b):
        from dual_window_scheduler import bounded_plan
        return bounded_plan(self.source,self.journal,self.account,self.boxes,self.custom,self.cursor,n,b)
    def advance_empty(self,p):
        old=self.cursor;self.cursor=p["next_cursor"];return self.cursor>old
    def send(self,p):
        n,b=send_new(self.journal,self.source,p["ids"],self.client,self.boxes,self.custom,self.ref,protocol_version=2)
        check((n,b)==(len(p["ids"]),p["bytes"]),"scheduler receipt mismatch")
        self.cursor=p["next_cursor"];return n,b
    def check_counts(self):
        for folder,box in self.boxes.items():
            wanted=self.journal.execute("SELECT count(*) FROM receipts WHERE logical_folder=? AND state='verified'",(folder,)).fetchone()[0]
            got=self.client.call("Email/query",{"filter":{"inMailbox":box},"limit":1,"calculateTotal":True})["total"]
            check(got==wanted,"per-folder count outside journal")
    def reconcile_and_close(self,d):
        self.check_counts()
        j=self.journal
        check(j.execute("SELECT count(*),count(DISTINCT destination_id),sum(size) FROM receipts WHERE state='verified'").fetchone()==(self.amount,self.amount,self.total),"source totals")
        check(j.execute("SELECT count(*) FROM uid_receipts_v2").fetchone()[0]==self.amount,"typed ledger")
        check(not j.execute("SELECT 1 FROM receipts WHERE state!='verified'").fetchone(),"pending")
        replay=sqlite3.connect(self.root/"replay.sqlite");schema(replay)
        n,b=send_new(replay,self.source,[30,31],self.client,self.boxes,self.custom,self.ref,protocol_version=2)
        check(n==2 and b>0,"same tuple replay")
        for k in ("scale-00000029","scale-00000030"):
            check(j.execute("SELECT destination_id FROM receipts WHERE source_key=?",(k,)).fetchone()==replay.execute("SELECT destination_id FROM receipts WHERE source_key=?",(k,)).fetchone(),"replay changed ID")
        replay.close();self.check_counts()
        self.source.db.close();self.idx.close();j.close();self.closed=True

def benchmark(p,alice,bob,c,cb,docker,total):
    check(os.getenv("GITHUB_ACTIONS")=="true" and total in (1024,10240,102400),"fixture only")
    p=p/"throughput";p.mkdir()
    maps=[]
    for name,admin in (("alice",alice),("bob",bob)):
        parent=admin.mailbox("Scale parent "+name)
        child=admin.call("Mailbox/set",{"create":{"x":{"name":"Scale arquivos & 2023","parentId":parent,"isSubscribed":True},"y":{"name":"Scale empty","parentId":parent,"isSubscribed":False}}})["created"]
        maps.append({name:parent,name+"/.Nested":child["x"]["id"]})
        expected={child["x"]["id"]:True,child["y"]["id"]:False}
        rows=admin.call("Mailbox/get",{"ids":list(expected)})["list"]
        check({r["id"]:r["isSubscribed"] for r in rows}==expected,"folders/subscriptions")
    from dual_window_scheduler import run,POLICY
    before=time.monotonic();lanes=[]
    def factory(account,client,box):
        lane=FixtureLane(p,account,client,box,total//2);lanes.append(lane);return lane
    # This callback confirms local source closure only, not target cleanup.
    # Outer fixture separately destroys every actual key and tests revocation;
    # job fails if that target cleanup is not proved.
    out=run([lambda:factory("alice",c,maps[0]),lambda:factory("bob",cb,maps[1])],cleanup=lambda d:len(lanes)==2 and all(l.closed for l in lanes))
    elapsed=time.monotonic()-before
    check(out["status"]=="INDEX_END_OR_BUDGET" and out["verified"]==total and out["errors"]==0,"scheduler exact workload")
    print("WINDOW_SCHEDULER_VERIFIED",out["verified"],"BYTES",out["bytes"],"WAVES",out["waves"],"SECONDS",round(elapsed,3),flush=True)
    # Real gateway ledger integrity across both accounts, excluding deliberate
    # earlier negative pending fixture. All benchmark rows have actual APPENDUID.
    out=docker("exec","hostei-fixture-gateway","python","-c","import sqlite3; c=sqlite3.connect('/run/migration-ledger/receipts.sqlite'); print(c.execute(\"SELECT count(*) FROM envelope WHERE state='verified'\").fetchone()[0]); print(c.execute(\"SELECT count(*) FROM imap_receipt WHERE uidvalidity IS NOT NULL AND uid IS NOT NULL\").fetchone()[0])")
    counts=[int(x) for x in out.splitlines()]
    check(counts[0]==total+48 and counts[1]==total+48,"target ledger totals")
    print("PASS scale target APPENDUID+verified ledger, exact MIME SHA/readback/date/flags, distinct IDs, empty nested subscriptions, zero source pending and resume without duplicates",flush=True)
