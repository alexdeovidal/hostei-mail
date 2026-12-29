"""Real exact-runtime fixture for resumable indexed migration with scoped key."""
import hashlib,http.client,os,pathlib,sqlite3,tempfile
from indexed_jmap_runner import batch,schema
from indexed_jmap_batch import batch_new
from source_stream_contract import Source,BLOCK
from jmap_stream_ci import Jmap,guard_path,check

class Client(Jmap):
    def digest_download(self,url):
        c=http.client.HTTPConnection("127.0.0.1",18080,timeout=90)
        try:
            c.request("GET",guard_path(url),headers={"Authorization":self.auth})
            r=c.getresponse();check(r.status==200,"readback status")
            n=0;h=hashlib.sha256()
            while True:
                b=r.read(BLOCK)
                if not b:break
                n+=len(b);h.update(b)
            return n,h.hexdigest()
        finally:c.close()

def main():
    check(os.getenv("GITHUB_ACTIONS")=="true","CI only")
    with tempfile.TemporaryDirectory() as tmp:
        root=pathlib.Path(tmp)
        src=root/"maildir";src.mkdir()
        index=root/"index";db=sqlite3.connect(index)
        db.execute("CREATE TABLE checkpoint(domain,status)")
        db.execute("INSERT INTO checkpoint VALUES('fixture.example','INVENTORIED_ONLY')")
        db.execute("CREATE TABLE source_index(relative_path TEXT PRIMARY KEY,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device)")
        clients={k:Client(k+"@example.org") for k in ("alice","bob")}
        boxes={k:c.mailbox("Index fixture") for k,c in clients.items()}
        raw=b"Subject: indexed fixture\r\n\r\n"+b"x"*(BLOCK*2)
        def add(account,name,loc="new"):
            folder=src/account/loc;folder.mkdir(parents=True,exist_ok=True)
            p=folder/name;p.write_bytes(raw);os.utime(p,(1700000000,1700000000))
            s=p.stat();db.execute("INSERT INTO source_index VALUES(?,?,?,?,?,?,?,?)",(str(p.relative_to(src)),account,name.partition(":2,")[0],loc,s.st_size,s.st_mtime_ns,s.st_ino,s.st_dev))
        for a in clients:
            add(a,"first");add(a,"duplicate")
        db.commit()
        s=Source(src,index,"fixture.example",set(clients))
        journal=sqlite3.connect(root/"journal");schema(journal)
        r=batch(journal,s,clients,boxes,{})
        check(r["counts"]=={"new":4},"first batch failed")
        print("Synthetic throughput: %d bytes in %.3fs (%d verified items)"%(r["bytes"],r["seconds"],r["counts"]["new"]))
        r=batch(journal,s,clients,boxes,{})
        check(r["counts"]=={"same":4},"repeat failed")
        (src/"alice"/"cur").mkdir()
        old=src/"alice"/"new"/"first";new=src/"alice"/"cur"/"first:2,S"
        old.rename(new);db.execute("UPDATE source_index SET relative_path='alice/cur/first:2,S',storage_state='cur' WHERE relative_path='alice/new/first'")
        add("bob","delta");db.commit()
        r=batch(journal,s,clients,boxes,{})
        check(r["counts"]=={"same":3,"flags":1,"new":1},"delta failed")
        r=batch(journal,s,clients,boxes,{})
        check(r["counts"]=={"same":5},"delta repeat failed")
        for account,client in clients.items():
            rows=client.call("Email/query",{"filter":{"inMailbox":boxes[account]}})["ids"]
            expected={x[0] for x in journal.execute("SELECT destination_id FROM receipts WHERE account=? AND state='verified'",(account,))}
            check(set(rows)==expected and len(rows)==len(expected),"multiplicity")
        for account,client in clients.items():
            names=["bulk"+str(i) for i in range(12)]
            for name in names:add(account,name)
            db.commit()
            ids=[x[0] for x in db.execute("SELECT rowid FROM source_index WHERE logical_folder=? AND message_key LIKE 'bulk%' ORDER BY rowid",(account,))]
            check(len(ids)==12,"bulk fixture count")
            n,sz=batch_new(journal,s,ids,client,boxes,{},workers=4)
            check(n==12 and sz==12*len(raw),"bulk verification")
            expected={x[0] for x in journal.execute("SELECT destination_id FROM receipts WHERE account=? AND state='verified'",(account,))}
            rows=client.call("Email/query",{"filter":{"inMailbox":boxes[account]}})["ids"]
            check(set(rows)==expected and len(rows)==len(expected),"bulk multiplicity")
            try:batch_new(journal,s,ids,client,boxes,{})
            except Exception:pass
            else:raise RuntimeError("bulk repeat was not rejected")
            check(set(client.call("Email/query",{"filter":{"inMailbox":boxes[account]}})["ids"])==expected,"bulk repeat changed IDs")
        print("PASS indexed runner: exact MIME, flags, repeat, delta, no duplicate records, multi-import 12x2 verified with four workers.")
if __name__=="__main__":main()
