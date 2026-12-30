"""End-to-end synthetic: exact packer, streaming B2 fake, signed independent
reader, lost ACK, no resend, separate manifest custody and isolated restore.
No network, no live credential or data.
"""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
sys.path.insert(0,os.path.join(os.path.dirname(__file__),"..","migration"))
import raw_mail_backup_lab as packer
from raw_b2_transport import B2, Scope, Hold
from raw_shard_journal import (Plan,Journal,ReaderJournal,canonical,digest,
    transport_receipt,independent_closure,estimate_micro)
from test_raw_b2_transport import Store,Gate

def run(*args):
    subprocess.check_call(["openssl"]+list(args),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def cert(base,label):
    k=os.path.join(base,label+".key")
    p=os.path.join(base,label+".crt")
    run("req","-x509","-newkey","rsa:3072","-keyout",k,"-out",p,"-nodes","-days","2","-subj","/CN=fixture-"+label)
    os.chmod(k,0o600);os.chmod(p,0o600)
    with open(p,"rb") as f:h=hashlib.sha256(f.read()).hexdigest()
    return k,p,h

def mkdir(parent,name):
    p=os.path.join(parent,name);os.mkdir(p,0o700);return p

def write(p,b):
    fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"wb") as f:f.write(b)

def sink(p):
    return os.fdopen(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"wb")

def receipt(plan,metadata,p):
    sha=hashlib.sha256();sh1=hashlib.sha1();n=0
    with open(p,"rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):
            n+=len(b);sha.update(b);sh1.update(b)
    assert n==metadata["stored_bytes"] and sha.hexdigest()==metadata["sha256"]
    return transport_receipt(plan,n,sha.hexdigest(),sh1.hexdigest())

class Integrated(unittest.TestCase):
    def test_archive_lost_ack_restore_and_closure(self):
        with tempfile.TemporaryDirectory() as root:
            os.chmod(root,0o700)
            source=mkdir(root,"source");cur=mkdir(source,"cur");new=mkdir(source,"new");mkdir(source,"tmp");empty=mkdir(source,".Sent")
            mkdir(empty,"cur");mkdir(empty,"new");mkdir(empty,"tmp")
            msg=b"From: synthetic@example.invalid\r\nSubject: fixture\r\n\r\nHello\r\n"
            write(os.path.join(cur,"one:2,RS"),msg)
            write(os.path.join(new,"two"),msg)  # duplicate content, distinct mailbox records
            write(os.path.join(source,"subscriptions"),b"Sent\n")
            write(os.path.join(source,"dovecot-keywords"),b"0 synthetic\n")
            index=os.path.join(root,"snapshot.sqlite")
            sid,records=packer.snapshot(source,index)
            with packer.ro_index(index,sid) as db:
                expected=db.execute("SELECT count(*),sum(CASE WHEN kind='f' THEN 1 ELSE 0 END),coalesce(sum(CASE WHEN kind='f' THEN size ELSE 0 END),0) FROM inventory").fetchone()
            self.assertEqual(records,expected[0])
            spool=mkdir(root,"cipher-source");remote=mkdir(root,"cipher-readback")
            sj=mkdir(root,"source-journal");rj=mkdir(root,"reader-journal")
            data_key,data_cert,data_pin=cert(root,"data")
            meta_key,meta_cert,meta_pin=cert(root,"meta")
            sign_key=os.path.join(root,"sign.key");sign_pub=os.path.join(root,"sign.pub")
            run("genrsa","-out",sign_key,"3072");os.chmod(sign_key,0o600)
            run("rsa","-in",sign_key,"-pubout","-out",sign_pub);os.chmod(sign_pub,0o600)
            with open(sign_pub,"rb") as f:sign_pin=hashlib.sha256(f.read()).hexdigest()
            expiry=int(time.time())+172799
            scope=Scope("synthetic-safe-bucket","a"*24,"raw/"+"b"*32+"/"+"c"*32+"/",expiry,expiry*1000+30*86400*1000)
            creds={"key_id":"fake","application_key":"fake","expirationTimestamp":expiry*1000+1000}
            cfg={"schema":1,"snapshot":sid,"expected_records":expected[0],"expected_files":expected[1],"expected_file_bytes":expected[2],"scope_prefix":scope.prefix,"deadline":expiry,"retention_ms":scope.retention_ms,"first_cap":200000000000,"total_cap":400000000000,"prior_protected_bytes":0,"prior_egress_bytes":0,"reserve_micro":100000,"signing_public_sha256":sign_pin,"baseline":[]}
            plan=Plan(cfg,digest(cfg),scope)
            store=Store(scope);gate=Gate()
            def client(role):
                store.role=role
                return B2(creds,role,scope,gate,opener=store)
            ledger=Journal(sj,plan,sign_pub,create=True)
            writer=client("writer");ledger.bind_writer(writer)
            g=packer.export_shards(source,index,sid,spool,data_cert,data_pin,64*packer.MIB)
            first=next(g);g.close()
            tr=receipt(plan,first,os.path.join(spool,first["name"]))
            store.bad_ack=True
            with open(os.path.join(spool,first["name"]),"rb") as f:
                with self.assertRaises(Hold):ledger.send_new(first,tr,writer,f)
            self.assertEqual(store.puts,1);self.assertEqual(ledger.status()["pending"],1)
            ledger.close()
            ledger=Journal(sj,plan,sign_pub)
            writer=client("writer");ledger.bind_writer(writer)
            with open(os.path.join(spool,first["name"]),"rb") as f:
                with self.assertRaises(Hold):ledger.send_new(first,tr,writer,f)
            self.assertEqual(store.puts,1)
            independent=ReaderJournal(rj,plan,sign_pub,sign_key)
            intent=ledger.records()[0]["intent"]
            with sink(os.path.join(remote,first["name"])) as f:
                signed=independent.prove_once(intent,client("reader"),restore_sink=f)
            ledger.adopt(signed)
            independent.close()
            independent=ReaderJournal(rj,plan,sign_pub,sign_key)
            self.assertEqual(independent.prove_once(intent,client("reader")),signed)
            self.assertEqual(ledger.status()["pending"],0)
            # No need to regenerate committed randomized shard, even if local
            # encrypted source spool no longer exists.
            os.unlink(os.path.join(spool,first["name"]))
            prior=ledger.prior_receipts()
            with self.assertRaises(packer.Stop):
                list(packer.export_shards(source,index,sid,spool,data_cert,data_pin,64*packer.MIB,prior_receipts=prior,prove_prior=lambda x:False))
            def already_proved(r):
                row=ledger.records()[r["sequence"]]
                return row["intent"]["packer"]==r and row["proof"]==independent.prove_once(row["intent"],client("reader"))
            self.assertEqual(list(packer.export_shards(source,index,sid,spool,data_cert,data_pin,64*packer.MIB,prior_receipts=prior,prove_prior=already_proved)),[])
            coverage=packer.source_closure(source,index,sid,prior,64*packer.MIB)
            manifest=ledger.closure_ready(coverage)
            manifest_meta=packer.seal_manifest_bytes(canonical(manifest),spool,sid,meta_cert,meta_pin,data_pin)
            manifest_meta["manifest_sha256"]=digest(manifest)
            mt=receipt(plan,manifest_meta,os.path.join(spool,manifest_meta["name"]))
            store.bad_ack=False
            writer=client("writer")
            with open(os.path.join(spool,manifest_meta["name"]),"rb") as f:
                ci=ledger.send_new(manifest_meta,mt,writer,f,kind="closure")
            with sink(os.path.join(remote,manifest_meta["name"])) as f:
                proof=independent.prove_once(ci,client("reader"),restore_sink=f)
            ledger.adopt(proof)
            self.assertTrue(ledger.status()["closure_uploaded_verified"])
            closure_receipt={k:v for k,v in manifest_meta.items() if k!="manifest_sha256"}
            opened=json.loads(packer.open_manifest_bytes(remote,closure_receipt,sid,meta_pin,data_pin,meta_key).decode("ascii"))
            rows=ledger.records()
            proofs=[{"intent":rows[i]["intent"],"proof":rows[i]["proof"]} for i in sorted(rows)]
            out=independent_closure(plan,proofs,client("reader"),sign_pub,opened)
            self.assertEqual(out["versions"],2)
            restored=os.path.join(root,"new-isolated-restore")
            rr=packer.restore_shards(remote,[x["intent"]["packer"] for x in proofs[:-1]],sid,data_pin,data_key,restored,os.path.join(root,"restore.sqlite"))
            self.assertTrue(rr["verified"])
            with open(os.path.join(restored,"cur","one:2,RS"),"rb") as f:self.assertEqual(f.read(),msg)
            with open(os.path.join(restored,"new","two"),"rb") as f:self.assertEqual(f.read(),msg)
            self.assertTrue(os.path.isdir(os.path.join(restored,".Sent","cur")))
            self.assertEqual(store.puts,2)
            wrong=dict(opened,baseline=["not-approved"])
            with self.assertRaises(Hold):independent_closure(plan,proofs,client("reader"),sign_pub,wrong)
            # An unknown version after closure is never ignored.
            row=store.rows[tr["key"]][0]
            store.rows[tr["key"]].append(dict(row,fileId="duplicate"))
            with self.assertRaises(Hold):independent_closure(plan,proofs,client("reader"),sign_pub,opened)
            ledger.close();independent.close()

    def test_worst_case_budget_and_48h_retention(self):
        now=int(time.time());expiry=now+172799
        prefix="raw/"+"b"*32+"/"+"c"*32+"/"
        with self.assertRaises(Hold):
            Scope("synthetic-safe-bucket","a"*24,prefix,expiry,(now+31*86400)*1000)
        s=Scope("synthetic-safe-bucket","a"*24,prefix,expiry,(now+32*86400)*1000)
        c={"schema":1,"snapshot":"f"*64,"expected_records":1,"expected_files":1,"expected_file_bytes":1,
           "scope_prefix":prefix,"deadline":expiry,"retention_ms":s.retention_ms,"first_cap":200000000000,
           "total_cap":400000000000,"prior_protected_bytes":200000000000,"prior_egress_bytes":0,
           "reserve_micro":100000,"signing_public_sha256":"c"*64,"baseline":[]}
        p=Plan(c,digest(c),s);self.assertEqual(p.budget(200000000000),4880000)
        c=dict(c,prior_egress_bytes=200000000000)
        p=Plan(c,digest(c),s)
        with self.assertRaises(Hold):p.budget(200000000000)
        self.assertEqual(estimate_micro(200000000000,200000000000,100000),3490000)

if __name__=="__main__":unittest.main()
