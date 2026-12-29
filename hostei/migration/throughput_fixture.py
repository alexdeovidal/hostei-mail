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

def run_account(p,account,c,boxes,amount,offset=0,batch_items=128):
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
        data=mime(i+offset)
        file.write_bytes(data);stamp=1609459200+i*17;os.utime(file,(stamp,stamp))
        st=file.stat()
        idx.execute("INSERT INTO source_index VALUES(?,?,?,?,?,?,?,?)",(str(file.relative_to(root)),folder,key,state,st.st_size,st.st_mtime_ns,st.st_ino,st.st_dev))
        sizes["bytes"]+=st.st_size;expected[boxes[folder]]+=1
    idx.commit()
    source=Source(root,idxfile,"scale.example",{account})
    journal=sqlite3.connect(root/"receipts.sqlite");schema(journal)
    journal.execute("PRAGMA synchronous=FULL")
    cursor=count=total=0;durations=[];start=time.monotonic()
    while True:
        ids,last,sz,large,old,rows=plan(idx,journal,account,cursor,batch_items,64*1024*1024)
        check(not large and not old,"unexpected skip")
        if ids:
            # Two accounts always stay within shared 64MiB budget, including manifest.
            check(sz<=(15 if batch_items==64 else 30)*1024*1024,"fixture envelope too large")
            t=time.monotonic()
            n,m=send_new(journal,source,ids,c,boxes,{name:{"a":"fixturetag"} for name in names},hashlib.sha256(account.encode()).digest())
            check(n==len(ids) and m==sz,"incomplete receipt")
            count+=n;total+=m;durations.append(time.monotonic()-t)
        if not rows or last==cursor:break
        cursor=last
    elapsed=time.monotonic()-start
    check(count==amount and total==sizes["bytes"],"source totals mismatch")
    check(journal.execute("SELECT count(*),count(DISTINCT destination_id),sum(size) FROM receipts WHERE state='verified'").fetchone()==(amount,amount,total),"source ledger integrity")
    check(not journal.execute("SELECT 1 FROM receipts WHERE state!='verified'").fetchone(),"pending source")
    check(journal.execute("SELECT count(*),count(DISTINCT receipt_id) FROM uid_receipts_v2").fetchone()==(amount,amount),"typed ledger")
    from receipt_v2 import assert_legacy_reconciled
    assert_legacy_reconciled(journal,account)
    # A restart from first cursor must plan no new data across every page.
    cursor=seen=0
    while True:
        ids,last,_,large,old,rows=plan(idx,journal,account,cursor,128,64*1024*1024)
        check(not ids and not large,"resume produced duplicate")
        seen+=old
        if not rows or last==cursor:break
        cursor=last
    check(seen==amount,"resume did not reconcile all rows")
    # Reopen independent local source receipt store and re-send first duplicate
    # pair after all later thread merges. Target must return same stable receipts,
    # prove UID/flags/date and raw bytes again, never append duplicates.
    if os.getenv("HOSTEI_FIXTURE_TOTAL"):
        replay=sqlite3.connect(root/"replay.sqlite");schema(replay)
        d=(30-offset%31)%31
        if d==0:d=31
        ids=[d,d+1]
        n,m=send_new(replay,source,ids,c,boxes,{name:{"a":"fixturetag"} for name in names},hashlib.sha256(account.encode()).digest())
        check(n==2 and m>0,"replay incomplete")
        for key in (f"scale-{d-1:08d}",f"scale-{d:08d}"):
            a=journal.execute("SELECT destination_id FROM receipts WHERE source_key=?",(key,)).fetchone()
            z=replay.execute("SELECT destination_id FROM receipts WHERE source_key=?",(key,)).fetchone()
            check(a and a==z and a[0].startswith("imap_"),"stable UID changed after later thread activity")
        replay.close()
    for box,n in expected.items():
        result=c.call("Email/query",{"filter":{"inMailbox":box},"limit":1,"calculateTotal":True})
        check(result["total"]==n,"destination folder totals")
    print("SCALE_ACCOUNT_VERIFIED",amount,"BYTES",total,"SECONDS",round(elapsed,3),"BATCHES",len(durations),"P95_BATCH_SECONDS",round(sorted(durations)[int(.95*(len(durations)-1))],3),flush=True)
    source.db.close();idx.close();journal.close()
    return total,elapsed

def benchmark(p,alice,bob,c,cb,docker,total,extras=()):
    check(os.getenv("GITHUB_ACTIONS")=="true" and total in (1024,10240,102400),"fixture only")
    p=p/"throughput";p.mkdir()
    accounts=[("alice",alice,c),("bob",bob,cb)]+list(extras)
    check(len(accounts) in (2,4) and total%len(accounts)==0,"account fixture count")
    maps=[]
    for name,admin,client in accounts:
        parent=admin.mailbox("Scale parent "+name)
        child=admin.call("Mailbox/set",{"create":{"x":{"name":"Scale arquivos & 2023","parentId":parent,"isSubscribed":True},"y":{"name":"Scale empty","parentId":parent,"isSubscribed":False}}})["created"]
        maps.append({name:parent,name+"/.Nested":child["x"]["id"]})
        expected={child["x"]["id"]:True,child["y"]["id"]:False}
        rows=admin.call("Mailbox/get",{"ids":list(expected)})["list"]
        check({r["id"]:r["isSubscribed"] for r in rows}==expected,"folders/subscriptions")
    before=time.monotonic()
    count=len(accounts);amount=total//count
    with ThreadPoolExecutor(max_workers=count) as pool:
        # 2×512 and 4×256 contain the EXACT same multiset of MIME bytes:
        # each half corpus twice. 4 envelopes of 64 items remain below the
        # shared 64MiB budget, including their manifests.
        futures=[pool.submit(run_account,p,name,client,maps[i],amount,(i%2)*amount if count==4 else 0,64 if count==4 else 128) for i,(name,_,client) in enumerate(accounts)]
        result=[f.result() for f in futures]
    elapsed=time.monotonic()-before
    # Whole fixture includes local materialization, indexing, transfer, and
    # second-pass idempotence + folder checks. Transfer-only wall not inferred
    # from sum of per-account elapsed; report each and whole separately.
    print("SCALE_VERIFIED",total,"BYTES",sum(x[0] for x in result),"WALL_SECONDS",round(elapsed,3),"MESSAGES_PER_SECOND",round(total/elapsed,3),flush=True)
    # Real gateway ledger integrity across both accounts, excluding deliberate
    # earlier negative pending fixture. All benchmark rows have actual APPENDUID.
    out=docker("exec","hostei-fixture-gateway","python","-c","import sqlite3; c=sqlite3.connect('/run/migration-ledger/receipts.sqlite'); print(c.execute(\"SELECT count(*) FROM envelope WHERE state='verified'\").fetchone()[0]); print(c.execute(\"SELECT count(*) FROM imap_receipt WHERE uidvalidity IS NOT NULL AND uid IS NOT NULL\").fetchone()[0])")
    counts=[int(x) for x in out.splitlines()]
    check(counts[0]==total+48 and counts[1]==total+48,"target ledger totals")
    print("PASS scale target APPENDUID+verified ledger, exact MIME SHA/readback/date/flags, distinct IDs, empty nested subscriptions, zero source pending and resume without duplicates",flush=True)
