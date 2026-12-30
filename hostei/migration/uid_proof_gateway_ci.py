"""Exact hardened backend through actual opt-in same TLS gateway /uid-proof.
Synthetic CI only; no external addresses, production credentials or endpoints.
"""
import hashlib,json,os,pathlib,sqlite3,ssl,struct,subprocess,tempfile,time
from scoped_https_gateway_ci import docker,GatewayClient,NETWORK,GATE,BACKEND,SOURCE
from jmap_stream_ci import Jmap,CAP,check
from scoped_key_ci import raw,method,create
from uid_proof_gateway_lab import TLSReadback,MAX_REQUEST
from native_baseline_lab import canonical,digest
from target_uid_readback_lab import prior_pin
from envelope_receiver import schema
from source_stream_contract import Denied

def main():
    check(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("FIXTURE_INTERNAL_DELIVERY")=="true","fixture only")
    a=Jmap("alice@example.org");b=Jmap("bob@example.org");admin=raw("Basic YWRtaW46Ym9vdHN0cmFwLXNlY3JldA==");admin.api=a.api
    full=os.getenv("HOSTEI_FULL_NATIVE_LAUNCH")=="true"
    specs=None
    if full:
        from native_full_launch_fixture import seed_native
        specs=seed_native(a,b,pathlib.Path(os.environ["FIXTURE_CERT"]))
    docker("network","create","--internal","--subnet","172.28.199.0/24",NETWORK)
    keys=[]
    try:
        docker("network","connect","--ip",BACKEND,NETWORK,"hostei-migration-dest")
        perms=("authenticate","imapAuthenticate","imapCapability","imapAppend","imapList","imapExamine","imapFetch","jmapMailboxGet","jmapEmailGet","jmapEmailQuery")
        for c in (a,b):
            kid,secret=create(admin,c.aid,GATE+"/32",1200,perms);keys.append((c.aid,kid,secret))
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            p=pathlib.Path(tmp);p.chmod(0o755)
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=mail.example.org","-addext","subjectAltName=DNS:mail.example.org,IP:"+GATE,"-keyout",str(p/"tls.key"),"-out",str(p/"tls.crt")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            (p/"tls.key").chmod(0o644)
            now=int(time.time());cfg={"source_ip":SOURCE,"backend_ip":BACKEND,"backend_port":8080,"backend_host":"mail.example.org","host_header":"mail.example.org:8443","accounts":[a.aid,b.aid],"expires":now+(900 if full else 600),"work_until":now+(600 if full else 300),"drain_until":now+(780 if full else 480),"protocol_version":2,"append_workers":4,"rate_budget":1500,"port":8443,"imap_host":"mail.example.org","imap_port":993,"account_usernames":{a.aid:"alice@example.org",b.aid:"bob@example.org"},"imap_leaf_sha256":hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path(os.environ["FIXTURE_CERT"]).read_text())).hexdigest()}
            (p/"config.json").write_text(json.dumps(cfg));(p/"imap-ca.pem").write_bytes(pathlib.Path(os.environ["FIXTURE_CERT"]).read_bytes())
            ledger=p/"ledger";ledger.mkdir();db=sqlite3.connect(str(ledger/"receipts.sqlite"));schema(db);db.commit();db.close()
            subprocess.run(["sudo","chown","-R","2000:2000",str(ledger)],check=True);subprocess.run(["sudo","chmod","700",str(ledger)],check=True);subprocess.run(["sudo","chmod","600",str(ledger/"receipts.sqlite")],check=True)
            policy=p/"native";policy.mkdir()
            win="synthetic-native-proof-v1";pol={"schema":1,"windowId":win,"configSha256":digest(cfg),"expiresAt":cfg["expires"],"accounts":{c.aid:{"nativeSpecSha256":digest(specs[c.aid]) if full else "1"*64,"priorReceiptIds":[],"priorReceiptIdsSha256":prior_pin(c.aid,[])} for c in (a,b)}}
            (policy/"policy.json").write_bytes(canonical(pol));subprocess.run(["sudo","chown","-R","root:root",str(policy)],check=True);subprocess.run(["sudo","chmod","755",str(policy)],check=True);subprocess.run(["sudo","chmod","444",str(policy/"policy.json")],check=True)
            files=["scoped_https_gateway.py","envelope_receiver.py","local_imap_append.py","gateway_memory.py","window_health.py","uid_proof_gateway_lab.py","target_uid_readback_lab.py","native_baseline_lab.py","receipt_v2.py","indexed_jmap_runner.py","source_stream_contract.py"]
            mounts=[]
            for f in files:mounts.extend(["-v",str(pathlib.Path(__file__).with_name(f).resolve())+(":/gateway.py:ro" if f=="scoped_https_gateway.py" else ":/"+f+":ro")])
            docker("run","-d","--name","hostei-fixture-gateway","--network",NETWORK,"--ip",GATE,"--user","2000:2000","--cap-drop","ALL","--security-opt","no-new-privileges","--read-only","-v",str(p)+":/run/migration:ro","-v",str(ledger)+":/run/migration-ledger:rw","-v",str(policy)+":/run/migration-native-proof:ro","--memory","256m","--memory-swap","256m","--cpus","1.5","--pids-limit","64","-e","HOSTEI_MEMORY_GUARD=true","-e","HOSTEI_WINDOW_HEALTH=true","-e","HOSTEI_NATIVE_UID_PROOF=true","-e","HOSTEI_SYNTHETIC_FIXTURE=true","-e","HOSTEI_FIXTURE_WORKERS=4","-e","HOSTEI_FIXTURE_MULTIAPPEND=false","-e","HOSTEI_FIXTURE_UIDREADBACK=true",*mounts,"python:3.12-slim","python","-B","/gateway.py")
            for _ in range(30):
                try:c=GatewayClient(keys[0][2],p/"tls.crt",a.aid);break
                except Exception:
                    if docker("inspect","hostei-fixture-gateway","--format","{{.State.Running}}")!="true":
                        print(docker("logs","hostei-fixture-gateway"),flush=True)
                        raise RuntimeError("gateway startup")
                    time.sleep(.5)
            else:raise RuntimeError("gateway startup timeout")
            if full:
                from native_full_launch_fixture import full_launch
                full_launch(a,b,admin,keys,cfg,win,p,specs,NETWORK,GATE,SOURCE)
                keys=[]
                subprocess.run(["sudo","chown","-R",str(os.getuid())+":"+str(os.getgid()),str(ledger),str(policy)],check=True)
                return
            scope={"windowId":win,"targetAccount":a.aid,"nativeSpecSha256":"1"*64,"priorReceiptIdsSha256":prior_pin(a.aid,[]),"expiresAt":cfg["drain_until"]}
            cb=TLSReadback(c,scope);check(cb([])["verified"]==0,"empty preflight proof")
            folder=a.mailbox("UID proof fixture")
            wire=b"Subject: synthetic gateway UID proof\r\n\r\nfixture"
            ent={"ref":"2"*64,"sha256":hashlib.sha256(wire).hexdigest(),"size":len(wire),"mailboxId":folder,"keywords":{"$seen":True},"receivedAt":"2023-11-14T22:13:20Z"}
            manifest=canonical({"version":2,"accountId":a.aid,"records":[ent]})
            result=json.loads(c.request("POST","/migration/envelope",struct.pack(">I",len(manifest))+manifest+wire,{"Content-Type":"application/vnd.hostei.mail-envelope"}))["verified"]
            check(len(result)==1,"actual envelope receipt")
            x=result[0];rows=[{"targetAccount":a.aid,"mailboxId":folder,"uidvalidity":x["uidvalidity"],"uid":x["uid"],"receiptId":x["destinationId"],"size":len(wire),"sha256":ent["sha256"],"receivedAt":ent["receivedAt"],"keywords":ent["keywords"]}]
            check(cb(rows)["verified"]==1,"actual target-local fresh UID proof")
            q={"schema":1,**scope,"nonce":"3"*32,"issuedAt":int(time.time()),"expiresAt":int(time.time())+40,"receiptSetSha256":digest(rows),"rows":rows}
            rawq=canonical(q)
            check(json.loads(c.request("POST","/uid-proof",rawq,{"Content-Type":"application/json"}))["proof"]["verified"]==1,"fresh challenge")
            check(c.bad("/uid-proof",rawq)==403,"nonce replay accepted")
            for field,value in (("windowId","wrong-window-123456"),("targetAccount",b.aid),("nativeSpecSha256","4"*64),("receiptSetSha256","4"*64),("expiresAt",now-1)):
                bad=dict(q,nonce=hashlib.sha256(field.encode()).hexdigest()[:32]);bad[field]=value
                check(c.bad("/uid-proof",canonical(bad))==403,"wrong proof scope accepted")
            bad=dict(q,nonce="4"*32,rows=[dict(rows[0],uid="999")]);bad["receiptSetSha256"]=digest(bad["rows"])
            check(c.bad("/uid-proof",canonical(bad))==403,"wrong typed UID accepted")
            check(c.bad("/uid-proof")==403 and c.bad("/uid-proof",b"x"*(MAX_REQUEST+1))==403,"method/size accepted")
            bad_method=canonical({"using":CAP,"methodCalls":[["Email/get",{"accountId":a.aid,"ids":[]},"c"]]})
            check(c.bad("/jmap/",bad_method)==403,"external Email/get accepted")
            check(len(c.call("Email/query",{"filter":{"inMailbox":folder}})["ids"])==1,"proof altered mailbox")
            print("PASS actual TLS gateway scoped /uid-proof empty preflight, fresh exact APPENDUID/sha/date/flags, nonce replay/cross-account/window/expiry/oversize/method denied; no second APPEND",flush=True)
            for account,kid,secret in keys:
                out=method(admin,"x:ApiKey/set",{"accountId":account,"destroy":[kid]});check(kid in out[1].get("destroyed",[]),"key revoke")
            keys=[]
            docker("rm","-fv","hostei-fixture-gateway")
            subprocess.run(["sudo","chown","-R",str(os.getuid())+":"+str(os.getgid()),str(ledger),str(policy)],check=True)
    finally:
        for account,kid,secret in keys:
            try:method(admin,"x:ApiKey/set",{"accountId":account,"destroy":[kid]})
            except Exception:pass
        try:docker("rm","-fv","hostei-fixture-gateway")
        except Exception:pass
        try:docker("network","disconnect","-f",NETWORK,"hostei-migration-dest")
        except Exception:pass
        try:docker("network","rm",NETWORK)
        except Exception:pass
if __name__=="__main__":main()
