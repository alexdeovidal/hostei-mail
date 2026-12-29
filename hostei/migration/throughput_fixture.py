"""Synthetic-only real Maildir throughput fixture. No live hosts or credentials."""
import json, base64, collections, hashlib, os, pathlib, random, sqlite3, time
from concurrent.futures import ThreadPoolExecutor
from source_stream_contract import Source
from indexed_jmap_runner import schema
from envelope_job import plan
from envelope_sender import send_new
from jmap_stream_ci import check

def mime(i,seed):
    # Deliberate exact duplicates plus varied deterministic attachments and
    # printable bodies. No real user data. Typical ~100KiB with larger tails.
    n=i-1 if i%31==30 else i
    rng=random.Random(n+seed)
    # Realistic varied volume: mostly small, medium attachments and sparse
    # 2/6 MiB tails. All synthetic deterministic bytes. Distinct account/round seed.
    payload_size=6*1024*1024 if n%127==0 else 2*1024*1024 if n%53==0 else 768*1024 if n%20==0 else 192*1024 if n%5==0 else 24*1024
    payload=base64.encodebytes(rng.randbytes(payload_size)).replace(b"\n",b"\r\n")
    return (f"From: synthetic@example.org\r\nTo: synthetic@example.org\r\nSubject: Scale fixture {seed}-{n}\r\nMessage-ID: <scale-{seed}-{n}@example.org>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=fixture\r\n\r\n"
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
            data=mime(i,int(hashlib.sha256(account.encode()).hexdigest()[:12],16))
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
    check(os.getenv("GITHUB_ACTIONS")=="true" and total in (1024,10240),"fixture only")
    p=p/"throughput";p.mkdir()
    from dual_window_scheduler import run,POLICY
    # Keep the SAME gateway process across two bounded 5,120-message rounds.
    # Each round independently maintains the production 10k/4GiB cap.
    rounds=2 if total==10240 else 1
    check(total%rounds==0 and total//rounds<=POLICY["max_messages"],"fixture round cap")
    before=time.monotonic();aggregate=bytes_total=waves=0
    for round_no in range(rounds):
        maps=[];names=[]
        for name,admin in (("alice",alice),("bob",bob)):
            logical=f"{name}-r{round_no}";names.append(logical)
            parent=admin.mailbox("Scale parent "+logical)
            child=admin.call("Mailbox/set",{"create":{"x":{"name":"Scale arquivos & 2023","parentId":parent,"isSubscribed":True},"y":{"name":"Scale empty","parentId":parent,"isSubscribed":False}}})["created"]
            maps.append({logical:parent,logical+"/.Nested":child["x"]["id"]})
            expected={child["x"]["id"]:True,child["y"]["id"]:False}
            rows=admin.call("Mailbox/get",{"ids":list(expected)})["list"]
            check({r["id"]:r["isSubscribed"] for r in rows}==expected,"folders/subscriptions")
        lanes=[]
        def factory(account,client,box,amount,approved_id):
            lane=FixtureLane(p,account,client,box,amount);lanes.append(lane)
            if os.getenv("HOSTEI_STORAGE_GUARD_FIXTURE"):
                from autonomous_manifest_lab import ManifestBoundLane,digest_row
                lane.src=lane.source
                rows=[]
                for rid, in lane.idx.execute("SELECT rowid FROM source_index ORDER BY rowid"):
                    row=lane.source.row(rid)
                    rows.append({"id":rid,"bytes":row[4],"rowSha256":digest_row(row)})
                check(len(rows)==amount,"immutable synthetic manifest count")
                return ManifestBoundLane(lane,rows,hashlib.sha256(approved_id.encode()).hexdigest())
            return lane
        # Outer fixture independently revokes keys after both rounds.
        from automated_window import BoundaryHealth,DurableWindow
        status=json.loads(c.request("GET","/migration/status"))
        gate=BoundaryHealth(lambda:json.loads(c.request("GET","/migration/status")),status["workUntil"],status["expires"])
        d=p/("checkpoints-"+str(round_no));d.mkdir(mode=0o700)
        cap={"max_messages":POLICY["max_messages"],"max_bytes":POLICY["max_bytes"]}
        cp=DurableWindow(d,"synthetic-asymmetric-"+str(round_no),cap)
        # unequal 34-message difference ensures non-padded tail; each lane exact.
        half=total//rounds//2;amounts=[half-17,half+17]
        try:
            out=run([lambda:factory(names[0],c,maps[0],amounts[0],alice.aid),lambda:factory(names[1],cb,maps[1],amounts[1],bob.aid)],cleanup=lambda d:len(lanes)==2 and all(l.closed for l in lanes),stop_requested=gate,checkpoint=cp.checkpoint)
            cp.final(out,gate.reason)
        finally:cp.close()
        check(out["counts"]==amounts and cp.prev["verified"]==sum(amounts) and not gate.stopped,"asymmetric tail or checkpoint failed")
        print("PASS actual automatic health boundaries and durable asymmetric tail",out["counts"],flush=True)
        if os.getenv("HOSTEI_STORAGE_GUARD_FIXTURE"):print("PASS actual immutable source manifest wrapper applied to both synthetic lanes",flush=True)
        check(out["status"]=="INDEX_END_OR_BUDGET" and out["verified"]==total//rounds and out["errors"]==0,"scheduler exact workload")
        aggregate+=out["verified"];bytes_total+=out["bytes"];waves+=out["waves"]
        print("MEMORY_STRESS_ROUND_VERIFIED",round_no,aggregate,bytes_total,waves,flush=True)
    elapsed=time.monotonic()-before
    check(aggregate==total,"stress aggregate")
    print("WINDOW_SCHEDULER_VERIFIED",aggregate,"BYTES",bytes_total,"WAVES",waves,"SECONDS",round(elapsed,3),flush=True)
    # Real gateway ledger integrity across both accounts, excluding deliberate
    # earlier negative pending fixture. All benchmark rows have actual APPENDUID.
    out=docker("exec","hostei-fixture-gateway","python","-c","import sqlite3; c=sqlite3.connect('/run/migration-ledger/receipts.sqlite'); print(c.execute(\"SELECT count(*) FROM envelope WHERE state='verified'\").fetchone()[0]); print(c.execute(\"SELECT count(*) FROM imap_receipt WHERE uidvalidity IS NOT NULL AND uid IS NOT NULL\").fetchone()[0])")
    counts=[int(x) for x in out.splitlines()]
    check(counts[0]==total+48 and counts[1]==total+48,"target ledger totals")
    print("PASS scale target APPENDUID+verified ledger, exact MIME SHA/readback/date/flags, distinct IDs, empty nested subscriptions, zero source pending and resume without duplicates",flush=True)
