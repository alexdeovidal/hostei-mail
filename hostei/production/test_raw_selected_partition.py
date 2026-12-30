"""Selected immutable subset, UID delta, PARTIAL closure and rollback parser fixtures."""
import base64
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
sys.path.insert(0,os.path.join(os.path.dirname(__file__),"..","migration"))
import raw_mail_backup_lab as m
from raw_b2_transport import B2,Scope,Hold
from raw_shard_journal import Plan,Journal,ReaderJournal,canonical,digest,independent_closure
from raw_selected_partition import snapshot_selected,export_selected
from raw_dovecot_uid import parse,uid_entries,prepare
from raw_delta_plan import plan_delta,partitions,partial_manifest
from raw_callback_rollback import matching_rules,validate
from test_raw_b2_transport import Store,Gate
from test_raw_mail_integration import mkdir,write,run,cert,sink,receipt

def b64(s):return base64.b64encode(s.encode()).decode()

def folder(rows,uv=1,sub=True):
    return {"schema":1,"tenant":"a"*64,"account":"b"*64,"folder":"c"*64,"folder_name":b64("INBOX"),
            "uidvalidity":uv,"uidnext":99,"subscribed":sub,"special_use":"Inbox","keywords_sha256":"d"*64,
            "metadata_sha256":"e"*64,"entries":rows}
def e(uid,k,n=20,flags=(),state="cur",sha="f"*64):
    return {"uid":uid,"maildir_key":b64(k),"flags":sorted(flags),"bytes":n,"mtime_ns":10,
            "device":1,"inode":uid or 999,"payload_sha256":sha,"state":state}

class SourceWriterSeal(unittest.TestCase):
    def test_oaep_legacy_seal_and_scope(self):
        import zlib
        from raw_source_service import writer_credentials
        with tempfile.TemporaryDirectory() as p:
            os.chmod(p,0o700)
            key=os.path.join(p,"recipient.key");pub=os.path.join(p,"recipient.pub");sealed=os.path.join(p,"access.oaep");raw=os.path.join(p,"fixture")
            run("genrsa","-out",key,"3072");os.chmod(key,0o600)
            run("rsa","-in",key,"-pubout","-out",pub);os.chmod(pub,0o600)
            expiry=int(time.time())+600
            c={"bucket":"synthetic-safe-bucket","bucket_id":"a"*24,"prefix":"raw/"+"b"*32+"/"+"c"*32+"/","deadline":expiry,"writer_key":key,"writer_oaep":sealed}
            v={k:c[k] for k in ("bucket","bucket_id","prefix")}
            v.update(role="writer",capabilities=["listFiles","writeFiles"],expirationTimestamp=(expiry+60)*1000,key_id="synthetic",application_key="fixture")
            write(raw,zlib.compress(canonical(v)))
            run("pkeyutl","-encrypt","-pubin","-inkey",pub,"-in",raw,"-out",sealed,"-pkeyopt","rsa_padding_mode:oaep","-pkeyopt","rsa_oaep_md:sha256","-pkeyopt","rsa_mgf1_md:sha256")
            self.assertEqual(writer_credentials(c)["application_key"],"fixture")
            with self.assertRaises(Hold):writer_credentials(dict(c,bucket="wrong-bucket"))

class SourceHealth(unittest.TestCase):
    def test_writer_overlap_and_pressure(self):
        from raw_source_health import classify
        s={"load1":1.5,"iowait":2,"mem_mib":48000,"raid_ok":True,"writer_states":["active","inactive"],"swap_io":0,"deadline":int(time.time())+60}
        self.assertTrue(classify(s))
        for change in ({"writer_states":["active","active"]},{"writer_states":["unknown","inactive"]},{"iowait":5.1},{"load1":4.1},{"swap_io":1},{"mem_mib":8191},{"raid_ok":False},{"deadline":1}):
            with self.assertRaises(Hold):classify(dict(s,**change))

class SourceUID(unittest.TestCase):
    def test_v3_mapping_flags_and_negative(self):
        raw=b"3 V123 N99 G" + b"a"*32 + b"\n7 W81 :older,S=20:2,\n12 :newer,S=28:2,S\n"
        vv,nn,entries=parse(raw,[b"older,S=20:2,S",b"newer,S=28"])
        self.assertEqual((vv,nn),(123,99))
        self.assertEqual(entries,{b"older,S=20:2,S":7,b"newer,S=28":12})
        for broken in (raw.replace(b"3 V",b"2 V"),raw+b"7 :other\n",raw+b"13 :older,S=20:2,\n",raw[:-1],raw+b"4294967295 :overflow\n",raw+b"10 :unordered\n"):
            with self.assertRaises(Hold):parse(broken,[b"older,S=20"])
        stale=raw.replace(b"N99",b"N7")
        self.assertEqual(parse(stale,[b"older,S=20"]),(123,13,{b"older,S=20":7}))
        with self.assertRaises(Hold):parse(raw,[b"unassigned"])
        with self.assertRaises(Hold):parse(raw,[b"older,S=20",b"older,S=20:2,S"])
    def test_prepare_with_exact_metadata(self):
        with tempfile.TemporaryDirectory() as p:
            os.chmod(p,0o700);root=mkdir(p,"mail");cur=mkdir(root,"cur");mkdir(root,"new");mkdir(root,"tmp")
            path=os.path.join(cur,"sample:2,S");write(path,b"fixture")
            write(os.path.join(root,"dovecot-uidlist"),b"3 V77 N100\n9 :sample:2,F\n")
            st=os.stat(path)
            cov=prepare(root,os.path.join(p,"selected.db"),b"",[{"path":b"cur/sample:2,S","device":st.st_dev,"inode":st.st_ino,"bytes":st.st_size,"mtime_ns":st.st_mtime_ns}])
            self.assertEqual(cov["messages"],1);self.assertEqual(cov["files"],2);self.assertEqual(cov["uidvalidity"],77)
    def test_real_file_metadata_only(self):
        with tempfile.TemporaryDirectory() as p:
            os.chmod(p,0o700)
            write(os.path.join(p,"dovecot-uidlist"),b"3 V77 N100\n9 :sample:2,S\n")
            actual=uid_entries(p,b"",[{"path":b"cur/sample:2,F","device":1,"inode":2,"bytes":8,"mtime_ns":9}])
            self.assertEqual((actual[0]["uidvalidity"],actual[0]["uid"]),(77,9))
            with self.assertRaises(m.Stop):
                uid_entries(p,b"",[{"path":b"../sample","device":1,"inode":2,"bytes":8,"mtime_ns":9}])

class Delta(unittest.TestCase):
    def test_uid_and_metadata_changes(self):
        old=folder([e(1,"a"),e(2,"b"),e(3,"c")])
        current=folder([e(1,"a",flags=("Seen",)),e(2,"b",sha=None),e(4,"d"),e(None,"unindexed")],sub=False)
        d=plan_delta(old,current)
        self.assertEqual(d["new_copy"],[4]);self.assertEqual(d["metadata_delta"],[1])
        self.assertEqual(d["needs_payload_verify"],[2]);self.assertEqual(d["missing_preserve_tombstone"],[3])
        self.assertEqual(len(d["unassigned_validation_only"]),1);self.assertTrue(d["folder_metadata_changed"])
        self.assertFalse(d["global_complete"])
        proofs=[{"uid":1,"uidvalidity":1,"folder":"c"*64,"payload_sha256":"f"*64,
                 "cipher_sha256":"a"*64,"version_id":"fake1","bytes":20}]
        p=partial_manifest(old,current,proofs)
        self.assertEqual(p["status"],"PARTIAL");self.assertEqual(p["unverified_current_uids"],[2,4])
        self.assertFalse(p["global_complete"])
    def test_identity_and_partition_guards(self):
        old=folder([e(1,"a")])
        with self.assertRaises(Hold):plan_delta(old,folder([e(1,"a")],uv=2))
        with self.assertRaises(Hold):plan_delta(old,folder([e(1,"a",sha="1"*64)]))
        with self.assertRaises(Hold):plan_delta(old,folder([e(1,"a"),e(1,"b")]))
        x=folder([e(1,"a",n=105*1024*1024),e(2,"b",n=150*1024*1024),e(3,"c")])
        p=partitions(x,[1,2,3])
        self.assertEqual([r["uids"] for r in p],[[1],[2],[3]])
        with self.assertRaises(Hold):partitions(folder([e(1,"a",n=257*1024*1024)]),[1])

class Selected(unittest.TestCase):
    def test_selected_subset_real_fixture_and_partial_marker(self):
        with tempfile.TemporaryDirectory() as p:
            os.chmod(p,0o700);root=mkdir(p,"source");cur=mkdir(root,"cur");mkdir(root,"new");mkdir(root,"tmp")
            msg=b"Subject: synthetic\r\n\r\nChosen\r\n"
            write(os.path.join(cur,"selected:2,S"),msg);write(os.path.join(cur,"not-selected:2,S"),b"outside pilot")
            write(os.path.join(root,"dovecot-uidlist"),b"3 V7 N3\n1 :selected\n2 :not-selected\n")
            path=os.path.join(cur,"selected:2,S");st=os.stat(path)
            chosen=[{"path":b"cur/selected:2,S","uid":1,"uidvalidity":7,"device":st.st_dev,"inode":st.st_ino,"bytes":st.st_size,"mtime_ns":st.st_mtime_ns}]
            idx=os.path.join(p,"index.sqlite")
            cov=snapshot_selected(root,idx,b"",chosen,[b"dovecot-uidlist"])
            self.assertEqual(cov["messages"],1);self.assertEqual(cov["files"],2)
            source_dir=mkdir(p,"spool");readback=mkdir(p,"readback");sj=mkdir(p,"sj");rj=mkdir(p,"rj")
            dk,dc,dp=cert(p,"data");mk,mc,mp=cert(p,"metadata")
            sk=os.path.join(p,"sign.key");sp=os.path.join(p,"sign.pub")
            run("genrsa","-out",sk,"3072");os.chmod(sk,0o600);run("rsa","-in",sk,"-pubout","-out",sp);os.chmod(sp,0o600)
            with open(sp,"rb") as f:signpin=hashlib.sha256(f.read()).hexdigest()
            expiry=int(time.time())+1800
            scope=Scope("synthetic-safe-bucket","a"*24,"raw/"+"b"*32+"/"+"c"*32+"/",expiry,expiry*1000+30*86400*1000)
            cfg={"schema":1,"mode":"partial_partition","snapshot":cov["snapshot"],"expected_records":cov["records"],
                 "expected_files":cov["files"],"expected_file_bytes":cov["logical_file_bytes"],"scope_prefix":scope.prefix,
                 "deadline":expiry,"retention_ms":scope.retention_ms,"first_cap":200000000000,"total_cap":400000000000,
                 "prior_protected_bytes":0,"prior_egress_bytes":0,"reserve_micro":100000,"signing_public_sha256":signpin,"baseline":[]}
            plan=Plan(cfg,digest(cfg),scope)
            store=Store(scope);gate=Gate();creds={"key_id":"fake","application_key":"fake","expirationTimestamp":expiry*1000+1000}
            def client(role):store.role=role;return B2(creds,role,scope,gate,opener=store)
            ledger=Journal(sj,plan,sp,True);reader=ReaderJournal(rj,plan,sp,sk)
            r,coverage=export_selected(root,idx,cov["snapshot"],source_dir,dc,dp)
            tr=receipt(plan,r,os.path.join(source_dir,r["name"]))
            writer=client("writer");ledger.bind_writer(writer)
            with open(os.path.join(source_dir,r["name"]),"rb") as f:i=ledger.send_new(r,tr,writer,f)
            with sink(os.path.join(readback,r["name"])) as f:proof=reader.prove_once(i,client("reader"),restore_sink=f)
            ledger.adopt(proof)
            with self.assertRaises(Hold):ledger.closure_ready({})
            marker=ledger.partial_ready(coverage)
            self.assertEqual(marker["status"],"PARTIAL");self.assertFalse(marker["global_complete"])
            rr=m.seal_manifest_bytes(canonical(marker),source_dir,cov["snapshot"],mc,mp,dp)
            rr["manifest_sha256"]=digest(marker)
            rt=receipt(plan,rr,os.path.join(source_dir,rr["name"]))
            with open(os.path.join(source_dir,rr["name"]),"rb") as f:ci=ledger.send_new(rr,rt,client("writer"),f,kind="closure")
            with sink(os.path.join(readback,rr["name"])) as f:pr=reader.prove_once(ci,client("reader"),restore_sink=f)
            ledger.adopt(pr)
            meta={k:v for k,v in rr.items() if k!="manifest_sha256"}
            decoded=json.loads(m.open_manifest_bytes(readback,meta,cov["snapshot"],mp,dp,mk).decode("ascii"))
            rows=ledger.records();proofs=[{"intent":rows[i]["intent"],"proof":rows[i]["proof"]} for i in sorted(rows)]
            out=independent_closure(plan,proofs,client("reader"),sp,decoded)
            self.assertEqual(out["status"],"PARTIAL");self.assertFalse(out["global_complete"])
            target=os.path.join(p,"restored")
            result=m.restore_shards(readback,[r],cov["snapshot"],dp,dk,target,os.path.join(p,"restore.sqlite"))
            self.assertTrue(result["verified"])
            self.assertFalse(os.path.exists(os.path.join(target,"cur","not-selected:2,S")))
            with open(os.path.join(target,"cur","selected:2,S"),"rb") as f:self.assertEqual(f.read(),msg)
            self.assertTrue(os.path.exists(os.path.join(root,"cur","not-selected:2,S")))
            ledger.close();reader.close()
            # Modify chosen file after initial pin, then reselect against old proof.
            with open(path,"ab") as f:f.write(b"changed")
            with self.assertRaises(Hold):snapshot_selected(root,os.path.join(p,"drift.sqlite"),b"",chosen,[b"dovecot-uidlist"])

class SourceRunner(unittest.TestCase):
    def test_runner_recovers_callback_ack_without_resend(self):
        from raw_source_pilot import Pilot
        from raw_independent_partial import close_partial
        from raw_proof_callback import closure_sink
        with tempfile.TemporaryDirectory() as p:
            os.chmod(p,0o700);root=mkdir(p,"source");cur=mkdir(root,"cur");mkdir(root,"new");mkdir(root,"tmp")
            path=os.path.join(cur,"one:2,S");write(path,b"Subject: fixture\r\n\r\nSynthetic\r\n")
            st=os.stat(path);idx=os.path.join(p,"index.sqlite")
            cv=snapshot_selected(root,idx,b"",[{"path":b"cur/one:2,S","uid":1,"uidvalidity":7,"device":st.st_dev,"inode":st.st_ino,"bytes":st.st_size,"mtime_ns":st.st_mtime_ns}])
            spool=mkdir(p,"spool");sj=mkdir(p,"sj");rj=mkdir(p,"rj");closure_dir=mkdir(p,"closure");outdir=mkdir(p,"evidence")
            dk,dc,dp=cert(p,"data");mk,mc,mp=cert(p,"meta")
            sk=os.path.join(p,"sign.key");sp=os.path.join(p,"sign.pub")
            run("genrsa","-out",sk,"3072");os.chmod(sk,0o600);run("rsa","-in",sk,"-pubout","-out",sp);os.chmod(sp,0o600)
            with open(sp,"rb") as f:signpin=hashlib.sha256(f.read()).hexdigest()
            expiry=int(time.time())+1800
            scope=Scope("synthetic-safe-bucket","a"*24,"raw/"+"b"*32+"/"+"c"*32+"/",expiry,expiry*1000+30*86400*1000)
            cfg={"schema":1,"mode":"partial_partition","snapshot":cv["snapshot"],"expected_records":cv["records"],"expected_files":cv["files"],"expected_file_bytes":cv["logical_file_bytes"],"scope_prefix":scope.prefix,"deadline":expiry,"retention_ms":scope.retention_ms,"first_cap":200000000000,"total_cap":400000000000,"prior_protected_bytes":0,"prior_egress_bytes":0,"reserve_micro":100000,"signing_public_sha256":signpin,"baseline":[]}
            plan=Plan(cfg,digest(cfg),scope);store=Store(scope);gate=Gate()
            creds={"key_id":"fake","application_key":"fake","expirationTimestamp":expiry*1000+1000}
            def client(role):store.role=role;return B2(creds,role,scope,gate,opener=store)
            reader=ReaderJournal(rj,plan,sp,sk);j=Journal(sj,plan,sp,True)
            class Callback:
                requests=0
                statuses=0
                def request_once(self,i):
                    self.requests+=1
                    if i["kind"]=="closure":
                        with closure_sink(closure_dir) as out:
                            proof=reader.prove_once(i,client("reader"),restore_sink=out)
                    else:proof=reader.prove_once(i,client("reader"))
                    if self.requests==1:raise Hold("callback_transport_uncertain")
                    return proof
                def reconcile_status_once(self,i):
                    self.statuses+=1
                    return reader.lookup_only(i)
            cb=Callback()
            pilot=Pilot(plan,j,lambda:client("writer"),cb,lambda:True,lambda:gate,root,idx,spool,dc,dp,mc,mp)
            result=pilot.run()
            self.assertEqual(result["status"],"PARTIAL_UPLOADED_VERIFIED")
            self.assertFalse(result["global_complete"])
            self.assertEqual(store.puts,2);self.assertEqual(cb.requests,2);self.assertEqual(cb.statuses,1)
            # Restart after proof closure never re-encrypts or reuploads.
            j.close();j=Journal(sj,plan,sp)
            again=Pilot(plan,j,lambda:client("writer"),cb,lambda:True,lambda:gate,root,idx,spool,dc,dp,mc,mp)
            self.assertEqual(again.run()["proofs"],2)
            self.assertEqual(store.puts,2)
            j.close();reader.close()
            evidence=close_partial(plan,client("reader"),rj,closure_dir,sp,mp,dp,mk,outdir)
            self.assertEqual(evidence["versions"],2)
            self.assertEqual(evidence["status"],"PARTIAL")
            self.assertFalse(evidence["global_complete"])
            self.assertEqual(close_partial(plan,client("reader"),rj,closure_dir,sp,mp,dp,mk,outdir),evidence)
            with open(os.path.join(closure_dir,"closure.hmeta"),"ab") as f:f.write(b"corrupt")
            with self.assertRaises(Exception):close_partial(plan,client("reader"),rj,closure_dir,sp,mp,dp,mk,outdir)

class Rollback(unittest.TestCase):
    def test_exact_scope_and_no_untagged_rule(self):
        c={"schema":1,"source_ip":"192.0.2.1","listen_ip":"198.51.100.2","port":2443,
           "deadline":1,"service":"hostei-raw-proof-example.service","timer":"hostei-raw-proof-example-rollback.timer",
           "comment":"hostei-raw-proof-"+"a"*16,"armed_marker":"/run/hostei-raw-proof-fixture/armed.json","config_sha256":"b"*64}
        line="ufw allow from 192.0.2.1 to 198.51.100.2 port 2443 proto tcp comment 'hostei-raw-proof-"+("a"*16)+"'"
        # Documentation IPs deliberately not global; actual config must reject.
        with self.assertRaises(Hold):validate(c)
        self.assertEqual(len(matching_rules(line,c)),1)
        with self.assertRaises(Hold):matching_rules(line.split(" comment")[0],c)
        with self.assertRaises(Hold):matching_rules(line.replace("2443","2444"),c)
        with self.assertRaises(Hold):matching_rules(line+"\n"+line,c)
        self.assertEqual(matching_rules("ufw allow 443/tcp",c),[])

if __name__=="__main__":unittest.main()
