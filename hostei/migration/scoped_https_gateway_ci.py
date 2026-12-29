"""Exact hardened fixture behind isolated source-IP TLS gateway."""
import datetime,hashlib,http.client,io,json,os,pathlib,ssl,sqlite3,struct,subprocess,tempfile,time,urllib.parse
from envelope_sender import send_new
from source_stream_contract import Source
from indexed_jmap_runner import schema
from envelope_job import plan
from concurrent.futures import ThreadPoolExecutor
from jmap_stream_ci import Jmap,CAP,check
from scoped_key_ci import raw,method,create

def docker(*args):
    return subprocess.run(["docker",*args],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True).stdout.strip()
NETWORK="hostei-migration-gateway-net"
GATE="172.28.199.2"; BACKEND="172.28.199.3"; SOURCE="172.28.199.1"

class GatewayClient(Jmap):
    def __init__(self,key,cert,aid):
        self.auth="Bearer "+key
        self.hostname="mail.example.org";self.port=8443
        self.ctx=ssl.create_default_context(cafile=str(cert));self.timeout=3
        self.session=json.loads(self.request("GET","/jmap/session"));self.timeout=180
        self.aid=self.session["primaryAccounts"][CAP[1]]
        check(self.aid==aid and set(self.session["accounts"])=={aid},"wrong account")
        self.api="/jmap/"
        self.upload=urllib.parse.urlsplit(self.session["uploadUrl"].replace("{accountId}",aid)).path
    def conn(self):
        return http.client.HTTPSConnection(GATE,8443,timeout=self.timeout,context=self.ctx)
    def connection(self):return self.conn()
    def request(self,method,path,body=None,headers=None,stream=None,length=None):
        c=self.conn()
        try:
            h={"Host":"mail.example.org:8443","Authorization":self.auth,**(headers or {})}
            if stream is not None:
                c.putrequest(method,path,skip_host=True)
                h["Content-Length"]=str(length)
                for k,v in h.items(): c.putheader(k,v)
                c.endheaders()
                n=0
                while True:
                    b=stream.read(1024*1024)
                    if not b:break
                    c.send(b);n+=len(b)
                check(n==length,"stream mismatch")
            else:c.request(method,path,body,headers=h)
            r=c.getresponse();check(200<=r.status<300,"gateway status "+str(r.status))
            return r.read()
        finally:c.close()
    def digest(self,mid):
        e=self.get(mid)
        url=self.session["downloadUrl"].replace("{accountId}",self.aid).replace("{blobId}",e["blobId"]).replace("{name}","fixture.eml").replace("{type}","message%2Frfc822")
        u=urllib.parse.urlsplit(url)
        return hashlib.sha256(self.request("GET",u.path+("?"+u.query if u.query else ""))).hexdigest()
    def bad(self,path,body=None):
        c=self.conn()
        try:
            c.request("POST" if body else "GET",path,body=body,headers={"Host":"mail.example.org:8443","Authorization":self.auth,"Content-Type":"application/json"})
            r=c.getresponse();r.read();return r.status
        finally:c.close()

def main():
    check(os.getenv("GITHUB_ACTIONS")=="true","CI fixture only")
    alice=Jmap("alice@example.org");bob=Jmap("bob@example.org")
    admin=raw("Basic YWRtaW46Ym9vdHN0cmFwLXNlY3JldA==");admin.api=alice.api
    docker("network","create","--internal","--subnet","172.28.199.0/24",NETWORK)
    memory_probe=None
    monitor=None;monitor_root=None;timer_unit=None
    guarded=os.getenv("HOSTEI_STORAGE_GUARD_FIXTURE","")
    check(guarded in ("","ambiguous","stale"),"synthetic storage case")
    try:
        docker("network","connect","--ip",BACKEND,NETWORK,"hostei-migration-dest")
        kid,secret=create(admin,alice.aid,GATE+"/32",5400,("authenticate","imapAuthenticate","imapCapability","imapAppend","imapList","imapExamine","imapFetch","jmapMailboxGet","jmapEmailGet","jmapEmailQuery"))
        kid_b,secret_b=create(admin,bob.aid,GATE+"/32",5400,("authenticate","imapAuthenticate","imapCapability","imapAppend","imapList","imapExamine","imapFetch","jmapMailboxGet","jmapEmailGet","jmapEmailQuery"))
        # An ordinary direct/other proxy peer cannot use this credential.
        from scoped_key_ci import unauthorized
        check(unauthorized(secret),"public path accepted gateway credential")
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp); p.chmod(0o755)
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=mail.example.org","-addext","subjectAltName=DNS:mail.example.org,IP:"+GATE,"-keyout",str(p/"tls.key"),"-out",str(p/"tls.crt")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            (p/"tls.key").chmod(0o644) # disposable fixture only; production 0400 owned by runtime UID
            base_time=time.time()
            (p/"config.json").write_text(json.dumps({"source_ip":SOURCE,"backend_ip":BACKEND,"backend_port":8080,"backend_host":"mail.example.org","host_header":"mail.example.org:8443","accounts":[alice.aid,bob.aid],"expires":base_time+5400,"work_until":base_time+2700,"drain_until":base_time+3600,"protocol_version":2,"append_workers":int(os.getenv("HOSTEI_FIXTURE_WORKERS","4")),"rate_budget":1500,"port":8443,"imap_host":"mail.example.org","imap_port":993,"account_usernames":{alice.aid:"alice@example.org",bob.aid:"bob@example.org"},"imap_leaf_sha256":hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path(os.environ["FIXTURE_CERT"]).read_text())).hexdigest()}))
            (p/"imap-ca.pem").write_bytes(pathlib.Path(os.environ["FIXTURE_CERT"]).read_bytes())
            ledger=p/"ledger";ledger.mkdir();ledger.chmod(0o777) # synthetic disposable only; production owned UID2000 mode0700
            image=docker("image","inspect","python:3.12-slim","--format","{{.Id}}")
            print("Synthetic gateway runtime image:",image)
            storage_args=[]
            if guarded:
                # Separate root-owned status directory, never a credential mount.
                monitor_root=pathlib.Path(tempfile.mkdtemp())
                monitor_root.chmod(0o755)
                storage_dir=monitor_root/"storage-monitor"
                deadline_ns=int((base_time+2700)*1_000_000_000)
                window_id="synthetic-storage-"+guarded
                monitor=subprocess.Popen(["sudo","-n","env","GITHUB_ACTIONS=true",
                    str(pathlib.Path(os.environ["RUNNER_TEMP"])/"stress-venv/bin/python"),
                    str(pathlib.Path(__file__).with_name("storage_monitor_fixture.py").resolve()),
                    str(storage_dir),window_id,str(deadline_ns)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                for _ in range(100):
                    check(monitor.poll() is None,"synthetic monitor exited")
                    if (storage_dir/"status.json").exists():break
                    time.sleep(.1)
                else:raise RuntimeError("synthetic monitor startup timeout")
                from autonomous_storage_guard import read_status
                first=read_status(storage_dir);check(first["ok"],"initial synthetic storage scan")
                baseline=first["versions"]+first["deleteMarkers"]
                from storage_policy import config_digest
                from storage_policy_fixture import install_policy,activation_probes
                policy_dir=monitor_root/"policy"
                (p/"storage-policy.json").write_text(json.dumps(dict(windowId=window_id,deadlineNs=deadline_ns,baseline=baseline,maxRecords=1280,
                                                                     configSha256=config_digest(json.loads((p/"config.json").read_text())))))
                install_policy(policy_dir,p/"storage-policy.json")
                activation_probes(p,policy_dir,storage_dir,monitor_root,image)
                # The actual exact gateway uses the explicit candidate mode,
                # not a weaker synthetic loader.
                storage_args=["-e","HOSTEI_STORAGE_GUARD=true","-v",str(storage_dir)+":/run/migration-storage:ro",
                              "-v",str(policy_dir)+":/run/migration-storage-policy:ro",
                              "-v",str(pathlib.Path(__file__).with_name("autonomous_storage_guard.py").resolve())+":/autonomous_storage_guard.py:ro",
                              "-v",str(pathlib.Path(__file__).with_name("storage_policy.py").resolve())+":/storage_policy.py:ro"]
            docker("run","-d","--name","hostei-fixture-gateway","--network",NETWORK,"--ip",GATE,"--user","2000:2000","--cap-drop","ALL","--security-opt","no-new-privileges","--read-only","-v",str(p)+":/run/migration:ro","-v",str(pathlib.Path(__file__).with_name("scoped_https_gateway.py").resolve())+":/gateway.py:ro","-v",str(pathlib.Path(__file__).with_name("envelope_receiver.py").resolve())+":/envelope_receiver.py:ro","-v",str(pathlib.Path(__file__).with_name("local_imap_append.py").resolve())+":/local_imap_append.py:ro","-v",str(pathlib.Path(__file__).with_name("gateway_memory.py").resolve())+":/gateway_memory.py:ro","-v",str(pathlib.Path(__file__).with_name("window_health.py").resolve())+":/window_health.py:ro","-v",str(ledger)+":/run/migration-ledger:rw","--memory","256m","--memory-swap","256m","--cpus","1.5","--pids-limit","64","-e","MALLOC_ARENA_MAX=2","-e","MALLOC_MMAP_THRESHOLD_=131072","-e","MALLOC_TRIM_THRESHOLD_=131072","-e","HOSTEI_MEMORY_GUARD=true","-e","HOSTEI_WINDOW_HEALTH=true","-e","HOSTEI_SYNTHETIC_FIXTURE=true","-e","HOSTEI_FIXTURE_WORKERS="+os.getenv("HOSTEI_FIXTURE_WORKERS","4"),"-e","HOSTEI_FIXTURE_MULTIAPPEND="+os.getenv("HOSTEI_FIXTURE_MULTIAPPEND","false"),"-e","HOSTEI_FIXTURE_UIDREADBACK=true",*storage_args,image,"python","-B","/gateway.py")
            launched_gateway_id=docker("inspect","hostei-fixture-gateway","--format","{{.Id}}")
            from cgroup_stress_probe import Probe
            memory_probe=Probe("hostei-fixture-gateway")
            last=None
            for _ in range(20):
                check(docker("inspect","hostei-fixture-gateway","--format","{{.State.Running}}")=="true","gateway process exited")
                try:c=GatewayClient(secret,p/"tls.crt",alice.aid);break
                except (OSError,http.client.HTTPException) as e:last=e;time.sleep(1)
            else:raise RuntimeError("gateway failed to start")
            from window_health import verify_health
            status=json.loads(c.request("GET","/migration/status"))
            check(verify_health(status,base_time+2700,base_time+5400,time.time())>0,"live synthetic telemetry")
            check(c.bad("/migration/status?account=other")==403,"status query accepted")
            check(c.bad("/migration/status",b"{}")==403,"status POST accepted")
            bad=c.conn()
            try:
                bad.request("GET","/migration/status",headers={"Host":"mail.example.org:8443","Authorization":"Bearer API_invalid"})
                r=bad.getresponse();r.read();check(r.status==403,"unauthenticated status accepted")
            finally:bad.close()
            print("PASS same scoped token health endpoint; query, POST, invalid token refused")
            probe_pin="import ssl,sys; sys.path.insert(0,\x27/\x27); from local_imap_append import PinnedImap; ctx=ssl.create_default_context(cafile=\x27/run/migration/imap-ca.pem\x27); PinnedImap(\x27mail.example.org\x27,\x27"+BACKEND+"\x27,993,ctx,\x270\x27*64)"
            wrong_pin=subprocess.run(["docker","exec","hostei-fixture-gateway","python","-c",probe_pin],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            check(wrong_pin.returncode!=0 and b"local IMAP migration rejected" in wrong_pin.stderr,"wrong backend leaf accepted")
            print("PASS wrong backend IMAP leaf rejected before authentication")
            folder=alice.mailbox("TLS gateway fixture");data=b"Subject: fixture\r\n\r\n"+b"x"*(1024*1024)
            def envelope(items,account=alice.aid,corrupt=False,box=None,client=None):
                client=client or c
                records=[{"ref":hashlib.sha256(("fixture-"+str(i)).encode()).hexdigest(),"sha256":hashlib.sha256(raw).hexdigest(),"size":len(raw),"mailboxId":box or folder,"keywords":{"$seen":True},"receivedAt":"2023-11-14T22:13:20Z"} for i,raw in items]
                m=json.dumps({"version":2,"accountId":account,"records":records}).encode()
                payload=struct.pack(">I",len(m))+m+b"".join(raw for _,raw in items)
                if corrupt:payload=payload[:-1]+bytes([payload[-1]^1])
                conn=client.conn()
                try:
                    conn.request("POST","/migration/envelope",body=payload,headers={"Host":"mail.example.org:8443","Authorization":client.auth,"Content-Type":"application/vnd.hostei.mail-envelope"})
                    response=conn.getresponse();return response.status,response.read()
                finally:conn.close()
            # 16 distinct source receipts with duplicate MIME content.
            items=[(i,data) for i in range(16)]
            status,body=envelope(items);check(status==200,"envelope failed")
            verified=json.loads(body)["verified"];check(len(verified)==16 and len({v["destinationId"] for v in verified})==16,"envelope IDs")
            status,body=envelope(items);check(status==200 and json.loads(body)["verified"]==verified,"repeat envelope changed IDs")
            check(len(c.call("Email/query",{"filter":{"inMailbox":folder},"limit":100})["ids"])==16,"envelope multiplicity")
            if not guarded:check(envelope([(17,data)],corrupt=True)[0]==403,"corrupt envelope accepted")
            check(envelope([(18,b"Subject: wrong\\r\\n\\r\\nfixture")],account=bob.aid)[0]==403,"wrong account accepted")
            check(len(c.call("Email/query",{"filter":{"inMailbox":folder},"limit":100})["ids"])==16,"negative tests created data")
            pending_data=b"Subject: pending\\r\\n\\r\\nfixture";p_ref=hashlib.sha256(b"fixture-20").hexdigest()
            p_meta={"ref":p_ref,"sha256":hashlib.sha256(pending_data).hexdigest(),"size":len(pending_data),"mailboxId":folder,"keywords":{"$seen":True},"receivedAt":"2023-11-14T22:13:20Z"}
            p_row=[alice.aid,p_ref,json.dumps(p_meta,sort_keys=True,separators=(",",":"),ensure_ascii=True),None,"pending"]
            docker("exec","hostei-fixture-gateway","python","-c","import json,sqlite3,sys; c=sqlite3.connect(\x27/run/migration-ledger/receipts.sqlite\x27); c.execute(\x27INSERT INTO envelope VALUES(?,?,?,?,?)\x27,json.loads(sys.argv[1])); c.commit()",json.dumps(p_row))
            if not guarded:check(envelope([(20,pending_data)])[0]==403,"pending replay allowed")
            check(len(c.call("Email/query",{"filter":{"inMailbox":folder},"limit":100})["ids"])==16,"pending replay created duplicate")
            if not guarded:print("PASS pending target journal fails closed")
            child=alice.call("Mailbox/set",{"create":{"x":{"name":"Migração & arquivos","parentId":folder,"isSubscribed":True}}})["created"]["x"]["id"]
            stat,_=envelope([(19,data)],box=child);check(stat==200,"nested unicode mailbox failed")
            check(len(c.call("Email/query",{"filter":{"inMailbox":child}})["ids"])==1,"nested folder mismatch")
            check(c.bad("/jmap/upload/"+alice.aid,b"fixture")==403,"ordinary upload allowed")
            print("PASS bounded envelope 16 files, duplicate MIME, exact readback, retry same IDs, wrong account refused",flush=True)
            if not guarded:print("PASS corrupt body refused",flush=True)
            source_root=p/"source";source_root.mkdir();(source_root/"alice"/"new").mkdir(parents=True)
            idx=p/"source.sqlite";index=sqlite3.connect(idx)
            index.execute("CREATE TABLE checkpoint(domain,status)")
            index.execute("INSERT INTO checkpoint VALUES('fixture.example','INVENTORIED_ONLY')")
            index.execute("CREATE TABLE source_index(relative_path TEXT PRIMARY KEY,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device)")
            for i in range(12):
                name="stream-"+str(i);file=source_root/"alice"/"new"/name;file.write_bytes(data);os.utime(file,(1700000000,1700000000))
                st=file.stat();index.execute("INSERT INTO source_index VALUES(?,?,?,?,?,?,?,?)",(str(file.relative_to(source_root)),"alice",name,"new",st.st_size,st.st_mtime_ns,st.st_ino,st.st_dev))
            index.commit();source=Source(source_root,idx,"fixture.example",{"alice"});journal=sqlite3.connect(p/"source-receipts.sqlite");schema(journal)
            ids=[x[0] for x in index.execute("SELECT rowid FROM source_index ORDER BY rowid")]
            planned,*_=plan(index,journal,"alice",0)
            check(planned==ids,"bounded planning mismatch")
            started=time.monotonic();n,sz=send_new(journal,source,ids,c,{"alice":folder},{},b"f"*32)
            check((n,sz)==(12,12*len(data)),"sender totals")
            check(journal.execute("SELECT count(*) FROM receipts WHERE state='verified'").fetchone()[0]==12,"sender receipt count")
            try:send_new(journal,source,ids,c,{"alice":folder},{},b"f"*32)
            except Exception:pass
            else:raise RuntimeError("sender replay not rejected")
            check(len(c.call("Email/query",{"filter":{"inMailbox":folder},"limit":100})["ids"])==28,"sender repeat changed count")
            print("PASS actual bounded indexed source sender -> pinned TLS -> local IMAP/JMAP: %d bytes/%d messages in %.3fs"%(sz,n,time.monotonic()-started))
            mid=verified[0]["destinationId"]
            # Single-account cumulative >50MB; each separate envelope stays bounded.
            for n in range(30,33):
                chunk=b"Subject: fixture large\r\n\r\n"+b"x"*(20*1024*1024)
                status,body=envelope([(n,chunk)]);check(status==200,"cumulative large envelope failed")
            check(len(c.call("Email/query",{"filter":{"inMailbox":folder},"limit":100})["ids"])==31,"cumulative count")
            print("PASS 60 MiB cumulative local IMAP envelopes without ordinary JMAP upload")
            def bad_method(name,args):
                body=json.dumps({"using":CAP,"methodCalls":[[name,args,"c"]]}).encode()
                check(c.bad("/jmap/",body)==403,"forbidden method got through")
            bad_method("Email/query",{"accountId":bob.aid})
            bad_method("x:Account/query",{"accountId":alice.aid})
            bad_method("EmailSubmission/set",{"accountId":alice.aid,"create":{"x":{"emailId":mid}}})
            bad_method("Email/set",{"accountId":alice.aid,"destroy":[mid]})
            bad_method("Email/get",{"accountId":alice.aid,"ids":[mid]})
            bad_method("Email/changes",{"accountId":alice.aid,"sinceState":"0"})
            check(c.bad("/jmap/download/"+alice.aid+"/fake/fixture.eml")==403,"same-account raw download allowed")
            check(c.bad("/admin")==403,"admin path allowed")
            check(c.bad("/jmap/download/"+bob.aid+"/fake/fixture.eml")==403,"cross-account blob path allowed")
            from scoped_https_gateway import Gateway
            g=Gateway(("127.0.0.1",0),{})
            try:
                g.reserve_envelope(alice.aid,32*1024*1024)
                for target,size in ((alice.aid,1),(bob.aid,33*1024*1024)):
                    try:g.reserve_envelope(target,size)
                    except ValueError:pass
                    else:raise RuntimeError("same-account or budget reservation accepted")
                g.reserve_envelope(bob.aid,32*1024*1024)
                try:g.reserve_envelope("third",1)
                except ValueError:pass
                else:raise RuntimeError("third concurrent envelope accepted")
                g.release_envelope(bob.aid);g.release_envelope(alice.aid)
            finally:g.server_close()
            cb=GatewayClient(secret_b,p/"tls.crt",bob.aid);bf=bob.mailbox("Second exclusive fixture")
            with ThreadPoolExecutor(max_workers=2) as pool:
                one=pool.submit(envelope,[(100+i,data) for i in range(8)])
                two=pool.submit(envelope,[(200+i,data) for i in range(8)],bob.aid,False,bf,cb)
                for f in (one,two):
                    status,body=f.result();check(status==200 and len(json.loads(body)["verified"])==8,"dual account envelope failed")
            check(len(c.call("Email/query",{"filter":{"inMailbox":folder},"limit":100})["ids"])==39,"alice isolation mismatch")
            check(len(cb.call("Email/query",{"filter":{"inMailbox":bf},"limit":100})["ids"])==8,"bob isolation mismatch")
            check(envelope([(501,b"Subject: wrong account\r\n\r\nfixture")],bob.aid,False,bf,c)[0]==403,"alice token accepted bob payload")
            check(c.bad("/jmap/download/"+bob.aid+"/fake/fixture.eml")==403,"alice token accepted bob download")
            print("PASS two authenticated accounts simultaneously, same-account exclusivity, total payload budget and cross-account negative tests")
            probe="import ssl,http.client\ntry:\n c=http.client.HTTPSConnection('"+GATE+"',8443,timeout=4,context=ssl.create_default_context(cafile='/cert')); c.request('GET','/migration/status',headers={'Host':'mail.example.org:8443','Authorization':'Bearer API_fake','X-Forwarded-For':'"+SOURCE+"'}); r=c.getresponse(); assert r.status==403; print('OUTSIDER_DENIED_HTTP')\nexcept (ssl.SSLError,ConnectionResetError,http.client.RemoteDisconnected,BrokenPipeError): print('OUTSIDER_DENIED_TLS')"
            result=subprocess.run(["docker","run","--rm","--network",NETWORK,"--ip","172.28.199.4","-v",str(p/"tls.crt")+":/cert:ro",image,"python","-c",probe],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            if result.returncode!=0:print("SYNTHETIC_OUTSIDER_ERROR",result.returncode,result.stderr.decode(errors="replace")[-1000:])
            check(result.returncode==0 and result.stdout.strip() in (b"OUTSIDER_DENIED_TLS",b"OUTSIDER_DENIED_HTTP"),"unexpected outsider outcome")
            print("PASS exact engine: isolated gateway peer, TLS CA verification, wire readback, denied other peer, spoofed forwarding header, cross-account, admin, send and destroy")
            if os.getenv("HOSTEI_FIXTURE_TOTAL"):
                from throughput_fixture import benchmark
                benchmark(p,alice,bob,c,cb,docker,int(os.environ["HOSTEI_FIXTURE_TOTAL"]))
            if os.getenv("HOSTEI_INTEGRATED_STOP")=="true":
                from integrated_stop_fixture import exercise
                exercise(p,alice,bob,c,cb,docker)
            if guarded=="stale":
                # Stop only the synthetic loopback monitor, gateway remains alive.
                (monitor_root/"stop-monitor").touch()
                out,err=monitor.communicate(timeout=20)
                check(monitor.returncode==0 and b"SYNTHETIC_STORAGE_MONITOR_SCANS" in out,"synthetic monitor stop")
                print(out.decode().strip(),flush=True)
                time.sleep(16)
                fault=alice.mailbox("Synthetic stale storage status")
                check(json.loads(c.request("GET","/migration/status"))["stop"] is True,"stale storage status not sticky")
                check(envelope([(900003,b"Subject: stopped\r\n\r\nfixture")],box=fault)[0]==403,"APPEND admitted after stale status")
                check(c.call("Email/query",{"filter":{"inMailbox":fault},"limit":5,"calculateTotal":True})["total"]==0,"stale storage admitted APPEND")
                print("PASS real gateway closed admission on stale independent storage monitor; no APPEND",flush=True)
            else:
                # Synthetic-only fault injection: a real APPEND commits, but the
                # operator deliberately drops its UID acknowledgement before it
                # reaches the receipt ledger. Replay MUST NOT issue second APPEND.
                fault=alice.mailbox("Synthetic commit before durable ACK")
                fault_ref=hashlib.sha256(b"fixture-900001").hexdigest()
                fault_meta={"ref":fault_ref,"sha256":hashlib.sha256(data).hexdigest(),"size":len(data),"mailboxId":fault,"keywords":{"$seen":True},"receivedAt":"2023-11-14T22:13:20Z"}
                inject="""import json,sqlite3,sys,hashlib
sys.path.insert(0,'/')
from envelope_receiver import LocalJmap,canonical,schema
from local_imap_append import configure_profile,connect,mailbox_paths,append
request=json.load(sys.stdin);cfg=json.load(open('/run/migration/config.json'))
configure_profile(cfg);client=LocalJmap(cfg,'Bearer '+request['token']);e=request['meta']
assert client.aid==request['account'] and e['size']<=2*1024*1024
data=b'Subject: fixture\\r\\n\\r\\n'+b'x'*(1024*1024)
assert len(data)==e['size'] and hashlib.sha256(data).hexdigest()==e['sha256']
db=sqlite3.connect('/run/migration-ledger/receipts.sqlite');schema(db)
with db:
 db.execute('INSERT INTO envelope VALUES(?,?,?,NULL,?)',(client.aid,e['ref'],canonical(e),'pending'))
 db.execute('INSERT INTO imap_receipt VALUES(?,?,?,NULL,NULL)',(client.aid,e['ref'],'fixture-uid'))
i=connect(client,cfg)
try:
 paths=mailbox_paths(client.call('Mailbox/get',{})['list'])
 uv,u=append(i,paths[e['mailboxId']],e,data)
 assert uv and u
 # Deliberate loss of ACK persistence; no state change, no retry.
 print('SYNTHETIC_COMMIT_ACK_DISCARDED')
finally:i.logout();db.close()
"""
                injected=subprocess.run(["docker","exec","-i","hostei-fixture-gateway","python","-c",inject],input=json.dumps({"token":secret,"account":alice.aid,"meta":fault_meta}).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                check(injected.returncode==0 and b"SYNTHETIC_COMMIT_ACK_DISCARDED" in injected.stdout,"fault commit fixture failed")
                check(c.call("Email/query",{"filter":{"inMailbox":fault},"limit":5,"calculateTotal":True})["total"]==1,"fault commit missing")
                check(envelope([(900001,data)],box=fault)[0]==403,"commit-before-ACK replay admitted")
                check(c.call("Email/query",{"filter":{"inMailbox":fault},"limit":5,"calculateTotal":True})["total"]==1,"commit-before-ACK replay duplicated")
                print("PASS actual synthetic APPEND committed with deliberately unpersisted ACK, replay rejected and count unchanged",flush=True)

                if guarded:
                    check(json.loads(c.request("GET","/migration/status"))["stop"] is True,"ambiguous storage reservation did not latch")
                    check(envelope([(900003,b"Subject: stopped\r\n\r\nfixture")],box=fault)[0]==403,"new APPEND admitted after ambiguous receipt")
                    check(c.call("Email/query",{"filter":{"inMailbox":fault},"limit":5,"calculateTotal":True})["total"]==1,"ambiguous replay duplicate")
                    print("PASS real gateway sticky storage stop after ambiguous durable receipt; no duplicate or further APPEND",flush=True)
                else:
                    status,body=envelope([(900002,data)],box=fault)
                    check(status==200,"stale UID fixture import")
                    stale=json.loads(body)["verified"][0];fake="2" if stale["uidvalidity"]=="1" else "1"
                    fake_dest="imap_"+hashlib.sha256(json.dumps([alice.aid,fault,fake,stale["uid"]],separators=(",",":")).encode()).hexdigest()
                    tamper="""import sqlite3,json,sys
db=sqlite3.connect('/run/migration-ledger/receipts.sqlite');a,ref,uv,dest=json.loads(sys.argv[1])
with db:
 assert db.execute('UPDATE imap_receipt SET uidvalidity=? WHERE account=? AND ref=?',(uv,a,ref)).rowcount==1
 assert db.execute('UPDATE envelope SET destination=? WHERE account=? AND ref=? AND state=?',(dest,a,ref,'verified')).rowcount==1
"""
                    docker("exec","hostei-fixture-gateway","python","-c",tamper,json.dumps([alice.aid,stale["ref"],fake,fake_dest]))
                    check(envelope([(900002,data)],box=fault)[0]==403,"stale UIDVALIDITY replay admitted")
                    check(c.call("Email/query",{"filter":{"inMailbox":fault},"limit":5,"calculateTotal":True})["total"]==2,"stale UIDVALIDITY replay duplicated")
                    print("PASS stale UIDVALIDITY despite internally consistent receipt ID rejected before any duplicate APPEND",flush=True)
            # New UID readback permissions are explicit. Exercise actual IMAP
            # protocol negative cases inside synthetic isolated peer, not public.
            probe_uid="""import json,sys
sys.path.insert(0,'/')
from envelope_receiver import LocalJmap
from local_imap_append import connect
from imaplib import IMAP4
cfg=json.load(open('/run/migration/config.json'))
client=LocalJmap(cfg,'Bearer '+sys.stdin.read())
def denied(label,fn,selected=False):
    i=connect(client,cfg)
    try:
        if selected:
            t,_=i.select('INBOX',readonly=True);assert t=='OK','EXAMINE setup'
        try:
            t,_=fn(i)
            assert t!='OK',label+' unexpectedly allowed'
        except IMAP4.error:pass
        print("DENIED",label,flush=True)
    finally:
        try:i.logout()
        except (IMAP4.error,OSError):pass
denied('SELECT',lambda i:i.select('INBOX',readonly=False))
denied('STORE',lambda i:i.uid('STORE','1','+FLAGS','(\\Deleted)'),True)
denied('COPY',lambda i:i.uid('COPY','1','INBOX'),True)
denied('EXPUNGE',lambda i:i.expunge(),True)
denied('CREATE',lambda i:i.create('forbidden-new-folder'))
denied('DELETE',lambda i:i.delete('INBOX'))
print('PASS_READ_ONLY_IMAP_SCOPE')
"""
            result=subprocess.run(["docker","exec","-i","hostei-fixture-gateway","python","-c",probe_uid],input=secret.encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            if result.returncode!=0:print("SYNTHETIC_SCOPE_DIAGNOSTIC",result.stdout.decode(errors="replace")[-1000:],result.stderr.decode(errors="replace")[-1000:],flush=True)
            check(result.returncode==0 and b"PASS_READ_ONLY_IMAP_SCOPE" in result.stdout,"expanded readback credential permits mutation or no read-only scope")
            check(not any(x["name"]=="forbidden-new-folder" for x in alice.call("Mailbox/get",{})["list"]),"forbidden folder created")
            print("PASS actual scoped IMAP read-only mutation denials",flush=True)
            if not guarded:
                # Deliberate synthetic cgroup pressure after normal stress and
                # negative tests. No OOM: reserve bounded bytes to ~180MiB, then
                # confirm sticky STOP and rejection of entirely new envelope.
                print("NORMAL_STRESS_CGROUP_PEAK",docker("exec","hostei-fixture-gateway","cat","/sys/fs/cgroup/memory.peak"),flush=True)
                pressure_code="""import pathlib,time
p=pathlib.Path('/sys/fs/cgroup/memory.current')
n=180*1024*1024-int(p.read_text())
assert 0<n<180*1024*1024
b=bytearray(n)
for k in range(0,n,4096):b[k]=1
print('SYNTHETIC_PRESSURE_ALLOCATED',flush=True)
time.sleep(7)
"""
                pressure=subprocess.Popen(["docker","exec","hostei-fixture-gateway","python","-c",pressure_code],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                try:
                    check(pressure.stdout.readline().strip()==b"SYNTHETIC_PRESSURE_ALLOCATED","pressure fixture allocation failed")
                    stopped=False
                    for _ in range(10):
                        hs=json.loads(c.request("GET","/migration/status"))
                        if hs["stop"] is True:
                            check(hs["highStreak"]>=2 and hs["events"]["max"]==hs["events"]["oom"]==hs["events"]["oom_kill"]==0,"unexpected pressure reason")
                            stopped=True;break
                        time.sleep(.5)
                    check(stopped,"sticky gateway cgroup stop not observed")
                    check(envelope([(900003,b"Subject: stopped\r\n\r\nfixture")],box=fault)[0]==403,"new envelope admitted after memory stop")
                    check(c.call("Email/query",{"filter":{"inMailbox":fault},"limit":5,"calculateTotal":True})["total"]==2,"new message after STOP")
                finally:
                    _,err=pressure.communicate(timeout=20)
                    check(pressure.returncode==0,"pressure fixture failed")
                check(json.loads(c.request("GET","/migration/status"))["stop"] is True,"STOP cleared after memory release")
                print("PASS actual gateway cgroup pressure two samples, sticky stop, new APPEND denied, no OOM",flush=True)
            if guarded=="ambiguous":
                # A separately scheduled local synthetic root callback invokes
                # the actual loopback engine API. No source approval inference.
                check(pathlib.Path("/proc/1/comm").read_text().strip()=="systemd","systemd fixture unavailable")
                timer_root=monitor_root/"timer-revoke"
                subprocess.run(["sudo","-n","install","-d","-m","0755","-o","root","-g","root",str(timer_root)],check=True)
                cfg_source=p/"revoke-config.json"
                cfg_source.write_text(json.dumps({"windowId":"synthetic-storage-ambiguous","accounts":[{"accountId":alice.aid,"keyId":kid},{"accountId":bob.aid,"keyId":kid_b}]}))
                cfg_source.chmod(0o600)
                subprocess.run(["sudo","-n","install","-m","0600","-o","root","-g","root",str(cfg_source),str(timer_root/"revoke.json")],check=True)
                cfg_source.unlink()
                timer_unit="hostei-storage-revoke-ci-"+str(os.getpid())
                before_timer=time.time_ns()
                subprocess.run(["sudo","-n","systemd-run","--unit="+timer_unit,"--on-active=5s","--timer-property=AccuracySec=1s",
                    "--setenv=GITHUB_ACTIONS=true","--setenv=RUNNER_ENVIRONMENT=github-hosted",
                    "--property=Restart=no","--property=RemainAfterExit=yes","--property=RuntimeMaxSec=30s","--property=UMask=0077",
                    "--property=NoNewPrivileges=yes","--property=ProtectSystem=strict","--property=ReadWritePaths="+str(timer_root),
                    "/usr/bin/python3","-B",str(pathlib.Path(__file__).with_name("revoke_timer_fixture.py").resolve()),str(timer_root/"revoke.json")],check=True)
                subprocess.run(["sudo","-n","systemctl","is-active",timer_unit+".timer"],check=True)
                for _ in range(40):
                    if (timer_root/"receipt.json").exists():
                        state=subprocess.check_output(["sudo","-n","systemctl","show",timer_unit+".service","-p","SubState","--value"],text=True).strip()
                        if state=="exited":break
                    time.sleep(1)
                else:
                    subprocess.run(["sudo","-n","journalctl","-u",timer_unit+".service","--no-pager","-n","20"],check=False)
                    raise RuntimeError("independent synthetic revoke timer failed")
                for prop,val in (("ExecMainStatus","0"),("NRestarts","0"),("Result","success")):
                    check(subprocess.check_output(["sudo","-n","systemctl","show",timer_unit+".service","-p",prop,"--value"],text=True).strip()==val,"timer service result")
                proof=json.loads((timer_root/"receipt.json").read_text())
                check(proof=={"windowId":"synthetic-storage-ambiguous","revoked":2,"readbackNotFound":2,"originalLoginUnchanged":True,"finishedNs":proof["finishedNs"]} and before_timer<proof["finishedNs"]<=time.time_ns(),"exact callback receipt")
                journal=subprocess.check_output(["sudo","-n","journalctl","-u",timer_unit+".service","--no-pager","-o","cat"],text=True)
                safe=[line for line in journal.splitlines() if line.startswith(("SYNTHETIC_REVOKE_SCOPE ","SYNTHETIC_APIKEY_GET_BEFORE ","SYNTHETIC_APIKEY_GET_AFTER "))]
                check(len(safe)==5,"aggregate API readback journal")
                for line in safe:print(line,flush=True)
                print("PASS independent real synthetic systemd timer revoke; two exact ID-only notFound readbacks, no restart, original login unchanged",flush=True)
            else:
                out=method(admin,"x:ApiKey/set",{"accountId":alice.aid,"destroy":[kid]})
                check(kid in out[1].get("destroyed",[]),"revoke failed")
                out=method(admin,"x:ApiKey/set",{"accountId":bob.aid,"destroy":[kid_b]})
                check(kid_b in out[1].get("destroyed",[]),"second revoke failed")
            for _ in range(30):
                if c.bad("/jmap/session") in (401,403) and cb.bad("/jmap/session") in (401,403) and c.bad("/migration/status") in (401,403) and cb.bad("/migration/status") in (401,403):break
                time.sleep(1)
            else:raise RuntimeError("revoked API keys still accepted")
            print("PASS both temporary keys revoked and rejected through gateway",flush=True)
            memory_probe.finish(strict=True)
            if guarded=="ambiguous":
                check(docker("inspect","hostei-fixture-gateway","--format","{{.Id}}")==launched_gateway_id,"gateway identity")
                docker("stop","--time","10",launched_gateway_id)
                check(docker("inspect",launched_gateway_id,"--format","{{.State.Running}}")=="false","gateway did not stop")
                print("PASS independent post-revoke readback denied and exact synthetic gateway stopped",flush=True)
    finally:
        if timer_unit is not None:
            subprocess.run(["sudo","-n","systemctl","stop",timer_unit+".timer",timer_unit+".service"],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if monitor_root is not None:
            (monitor_root/"stop-monitor").touch()
            if monitor is not None:
                out,err=monitor.communicate(timeout=20)
                check(monitor.returncode==0 and b"SYNTHETIC_STORAGE_MONITOR_SCANS" in out,"synthetic monitor exit")
                print(out.decode().strip(),flush=True)
            # Only ephemeral local fixture files, no provider data deletion.
            subprocess.run(["sudo","-n","rm","-f",str(monitor_root/"storage-monitor/status.json")],check=True)
            subprocess.run(["sudo","-n","rmdir",str(monitor_root/"storage-monitor")],check=True)
            from storage_policy_fixture import cleanup_policy
            cleanup_policy(monitor_root)
            timer_root=monitor_root/"timer-revoke"
            if timer_root.exists():
                for f in ("revoke.json","receipt.json"):
                    subprocess.run(["sudo","-n","rm","-f",str(timer_root/f)],check=True)
                subprocess.run(["sudo","-n","rmdir",str(timer_root)],check=True)
            (monitor_root/"stop-monitor").unlink()
            monitor_root.rmdir()
        if memory_probe is not None:memory_probe.finish(strict=False)
        subprocess.run(["docker","logs","hostei-fixture-gateway"])
        subprocess.run(["docker","rm","-f","hostei-fixture-gateway"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(["docker","network","disconnect",NETWORK,"hostei-migration-dest"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(["docker","network","rm",NETWORK],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
if __name__=="__main__":main()
