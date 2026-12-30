"""Loopback mTLS callback fixture with fake B2 and distinct signed custody."""
import hashlib
import http.client
import json
import os
import ssl
import tempfile
import threading
import time
import unittest
from raw_b2_transport import B2, Scope, Hold
from raw_shard_journal import Plan, Journal, ReaderJournal, canonical, digest
from raw_proof_callback import ProofClient,ProofServer,leaf_pin,tls_context
from test_raw_b2_transport import Store,Gate
from test_raw_mail_integration import run,mkdir,write

def tls_leaf(base,label,role):
    k=os.path.join(base,label+".key");p=os.path.join(base,label+".crt")
    cfg=os.path.join(base,label+".conf")
    data=("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n"
          "[dn]\nCN=fixture-"+label+"\n[ext]\nbasicConstraints=critical,CA:TRUE\n"
          "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign\n"
          "extendedKeyUsage="+role+"Auth\nsubjectAltName=IP:127.0.0.1\n")
    write(cfg,data.encode("ascii"))
    run("req","-x509","-newkey","rsa:2048","-keyout",k,"-out",p,"-nodes","-days","1","-config",cfg)
    os.chmod(k,0o600);os.chmod(p,0o600)
    return k,p,leaf_pin(p)

class Protocol(unittest.TestCase):
    def test_exact_mtls_and_status_only_after_lost_callback(self):
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base,0o700)
            s=mkdir(base,"source-journal");r=mkdir(base,"reader-journal")
            sk,sc,sp=tls_leaf(base,"server","server")
            ck,cc,cp=tls_leaf(base,"client","client")
            wk,wc,wp=tls_leaf(base,"wrong-client","client")
            signkey=os.path.join(base,"sign.key");pub=os.path.join(base,"sign.pub")
            run("genrsa","-out",signkey,"3072");os.chmod(signkey,0o600)
            run("rsa","-in",signkey,"-pubout","-out",pub);os.chmod(pub,0o600)
            with open(pub,"rb") as f:pin=hashlib.sha256(f.read()).hexdigest()
            expiry=int(time.time())+1800
            scope=Scope("synthetic-safe-bucket","a"*24,"raw/"+"b"*32+"/"+"c"*32+"/",expiry,expiry*1000+30*86400*1000)
            cfg={"schema":1,"snapshot":"d"*64,"expected_records":1,"expected_files":1,"expected_file_bytes":1,
                 "scope_prefix":scope.prefix,"deadline":expiry,"retention_ms":scope.retention_ms,
                 "first_cap":200000000000,"total_cap":400000000000,"prior_protected_bytes":0,
                 "prior_egress_bytes":0,"reserve_micro":100000,"signing_public_sha256":pin,"baseline":[]}
            plan=Plan(cfg,digest(cfg),scope)
            data=b"opaque synthetic bytes"
            sha=hashlib.sha256(data).hexdigest()
            filename=os.path.join(base,"cipher")
            write(filename,data)
            packer={"schema":1,"snapshot":cfg["snapshot"],"sequence":0,"records":1,"plain_bytes":10,
                    "stored_bytes":len(data),"sha256":sha,"name":"shard-00000000.hraw"}
            tr={"key":scope.object_key(sha),"sha256":sha,"sha1":hashlib.sha1(data).hexdigest(),"bytes":len(data)}
            store=Store(scope);gate=Gate()
            creds={"key_id":"fake","application_key":"fake","expirationTimestamp":expiry*1000+1000}
            store.role="writer";writer=B2(creds,"writer",scope,gate,opener=store)
            j=Journal(s,plan,pub,True);j.bind_writer(writer)
            with open(filename,"rb") as f:i=j.send_new(packer,tr,writer,f)
            reader=ReaderJournal(r,plan,pub,signkey)
            count=[0]
            def factory():
                count[0]+=1;store.role="reader"
                return B2(creds,"reader",scope,gate,opener=store)
            server_ctx=tls_context(True,sc,sk,cc,sp,cp)
            client_ctx=tls_context(False,cc,ck,sc,cp,sp)
            wrong_ctx=tls_context(False,wc,wk,sc,wp,sp)
            closure_dir=mkdir(base,"closure-ciphertext")
            srv=ProofServer(("127.0.0.1",0),"127.0.0.1",plan,server_ctx,cp,reader,factory,closure_dir)
            thread=threading.Thread(target=srv.serve_forever,kwargs={"poll_interval":0.05},daemon=True)
            thread.start()
            port=srv.server_address[1]
            try:
                cli=ProofClient("127.0.0.1",port,plan,client_ctx,sp,pub)
                wrong=ProofClient("127.0.0.1",port,plan,wrong_ctx,sp,pub)
                with self.assertRaises(Hold):wrong.request_once(i,5)
                with self.assertRaises(Hold):ProofClient("127.0.0.1",port,plan,client_ctx,"e"*64,pub).request_once(i,5)
                with self.assertRaises(Hold):cli.reconcile_status_once(i,5)
                self.assertEqual(count[0],0)
                def raw(path,body):
                    c=http.client.HTTPSConnection("127.0.0.1",port,context=client_ctx,timeout=5)
                    try:
                        c.request("POST",path,body=body,headers={"Content-Type":"application/json","Content-Length":str(len(body))})
                        response=c.getresponse();code=response.status;response.read();return code
                    finally:c.close()
                self.assertEqual(raw("/admin",canonical(i)),400)
                self.assertEqual(raw("/v1/proof",canonical(dict(i,plan="f"*64))),400)
                self.assertEqual(raw("/v1/proof",canonical(dict(i,credentials="forbidden"))),400)
                self.assertEqual(count[0],0)
                self.assertTrue(j.mark_proof_request(i))
                first=cli.request_once(i,5)  # Simulate response lost: do not adopt.
                self.assertFalse(j.mark_proof_request(i))
                signed=cli.reconcile_status_once(i,5)
                self.assertEqual(first,signed)
                j.adopt(signed)
                self.assertEqual(count[0],1)
                self.assertEqual(cli.request_once(i,5),signed)  # Repeated endpoint is read-only lookup.
                self.assertEqual(count[0],1)
                self.assertEqual(store.puts,1)
                self.assertEqual(os.listdir(closure_dir),[])
                closure=b"synthetic opaque closure ciphertext"
                sh=hashlib.sha256(closure).hexdigest()
                tr2={"key":scope.object_key(sh),"sha256":sh,"sha1":hashlib.sha1(closure).hexdigest(),"bytes":len(closure)}
                cp2={"schema":1,"snapshot":cfg["snapshot"],"plain_bytes":1,"stored_bytes":len(closure),"sha256":sh,"name":"closure.hmeta","manifest_sha256":"a"*64}
                i2={"schema":1,"plan":plan.id,"sequence":1,"kind":"closure","packer":cp2,"transport":tr2}
                store.role="writer";writer2=B2(creds,"writer",scope,gate,opener=store)
                p2=os.path.join(base,"cipher2");write(p2,closure)
                with open(p2,"rb") as f:writer2.upload_once(tr2,f)
                proof2=cli.request_once(i2,5)
                self.assertEqual(count[0],2)
                with open(os.path.join(closure_dir,"closure.hmeta"),"rb") as f:self.assertEqual(f.read(),closure)
                self.assertEqual(cli.reconcile_status_once(i2,5),proof2)
                self.assertEqual(cli.request_once(i2,5),proof2)
                self.assertEqual(count[0],2)
                self.assertEqual(store.puts,2)
                plan.p["deadline"]=int(time.time())-1
                with self.assertRaises(Hold):cli.reconcile_status_once(i,5)
                self.assertEqual(count[0],2)
            finally:
                srv.shutdown();srv.server_close();thread.join(2)
                j.close();reader.close()

    def test_wrong_source_ip(self):
        # Firewall/app ACL rejects before TLS. Real firewall remains separate gate.
        with tempfile.TemporaryDirectory() as base:
            os.chmod(base,0o700)
            sk,sc,sp=tls_leaf(base,"server","server")
            ck,cc,cp=tls_leaf(base,"client","client")
            class P:
                p={"deadline":int(time.time())+30}
            srv=ProofServer(("127.0.0.1",0),"127.0.0.2",P(),tls_context(True,sc,sk,cc,sp,cp),cp,None,lambda: self.fail("reader invoked"))
            thread=threading.Thread(target=srv.serve_forever,kwargs={"poll_interval":0.05},daemon=True)
            thread.start()
            try:
                c=http.client.HTTPSConnection("127.0.0.1",srv.server_address[1],timeout=3,context=tls_context(False,cc,ck,sc,cp,sp))
                try:
                    with self.assertRaises((OSError,ssl.SSLError)):c.connect()
                finally:c.close()
                self.assertGreaterEqual(srv.denied,1)
                self.assertEqual(srv.accepted,0)
            finally:srv.shutdown();srv.server_close();thread.join(2)

if __name__=="__main__":unittest.main()
