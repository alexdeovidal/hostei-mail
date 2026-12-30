"""Full explicit native launch on disposable CI source + hardened gateway.
No live/customer config, credentials or endpoints. Actual source/target writes
are synthetic only. Fixture management handoff performs independent cleanup.
"""
import functools,hashlib,json,os,pathlib,shutil,socket,sqlite3,ssl,subprocess,tempfile,time,smtplib
from unittest.mock import patch
from native_baseline_lab import canonical,digest,snapshot
from target_uid_readback_lab import prior_pin
from autonomous_manifest_lab import digest_row
from indexed_jmap_runner import schema
from receipt_v2 import schema as uid_schema
from automated_window import private_digest
from jmap_stream_ci import check
from scoped_key_ci import method
from native_source_launch_lab import launch

def write(p,b):
    p=pathlib.Path(p);fd=os.open(str(p),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(b);f.flush();os.fsync(f.fileno())
    return str(p)
def smtp(cert,sender,recipient):
    c=smtplib.SMTP("127.0.0.1",22025,timeout=20)
    try:
        c._host="mail.example.org";check(c.ehlo()[0]==250,"smtp EHLO")
        check(c.starttls(context=ssl.create_default_context(cafile=str(cert)))[0]==220,"smtp TLS")
        check(c.ehlo()[0]==250 and c.login(sender,"test-pass-123")[0]==235,"smtp fixture auth")
        check(c.mail(sender)[0]==250 and c.rcpt(recipient)[0]==250,"local recipient")
        data=("From: "+sender+"\r\nTo: "+recipient+"\r\nSubject: synthetic native\r\n\r\nfixture\r\n").encode()
        check(c.data(data)[0]==250,"smtp fixture accept")
    finally:c.close()
def seed_native(a,b,cert):
    smtp(cert,"alice@example.org","bob@example.org");smtp(cert,"bob@example.org","alice@example.org")
    for _ in range(60):
        if all(len(c.call("Email/query",{})["ids"])==1 for c in (a,b)):break
        time.sleep(1)
    else:raise RuntimeError("native fixture delivery missing")
    out={}
    for c in (a,b):
        s=snapshot(c,lambda:None)
        check(sum(len(x["ids"]) for x in s["folders"])==1,"native fixture identity")
        out[c.aid]={"schema":1,"targetAccount":c.aid,"folders":[{"mailboxId":x["mailboxId"],"ids":x["ids"]} for x in s["folders"]],"evidenceSha256":digest(s)}
    return out

def full_launch(a,b,admin,keys,cfg,win,p,specs,network,gate,source_ip):
    check(os.getenv("GITHUB_ACTIONS")=="true" and os.geteuid()==0,"isolated root CI only")
    os.umask(0o077)
    import autonomous_source_candidate as original_module
    import native_source_launch_lab as launcher
    from scoped_https_gateway_ci import docker
    from envelope_job import private_read as original_read
    base=pathlib.Path("/var/vmail/fixture.example")
    check(not base.exists(),"fixture source already exists")
    base.parent.mkdir(exist_ok=True);base.mkdir(mode=0o700)
    hosts=pathlib.Path("/etc/hosts");hosts_before=hosts.read_bytes()
    check(b"mail.example.org" not in hosts_before,"fixture hostname collision")
    with open(str(hosts),"ab") as f:f.write(("\n"+gate+" mail.example.org\n").encode())
    unit="hostei-native-fixture-"+os.urandom(5).hex()
    try:
        with tempfile.TemporaryDirectory(dir="/var/lib",prefix="hostei-native-launch-") as work:
            w=pathlib.Path(work);idx=w/"index.sqlite";ib=sqlite3.connect(str(idx))
            ib.execute("CREATE TABLE checkpoint(domain TEXT,status TEXT)")
            ib.execute("INSERT INTO checkpoint VALUES('fixture.example','INVENTORIED_ONLY')")
            ib.execute("CREATE TABLE source_index(relative_path TEXT PRIMARY KEY,logical_folder TEXT,message_key TEXT,storage_state TEXT,size_bytes INTEGER,mtime_ns INTEGER,inode INTEGER,device INTEGER)")
            lanes=[];manifest=[];native=[];total=0
            for rid,(name,client,(_,kid,secret)) in enumerate(zip(("alice","bob"),(a,b),keys),1):
                folder=name+"/inbox";d=base/folder/"new";d.mkdir(parents=True,mode=0o700)
                path=d/"fixture-one:2,S";wire=("Subject: synthetic migrated "+name+"\r\n\r\npayload").encode()
                path.write_bytes(wire);os.utime(str(path),(1700000000,1700000000));st=path.stat()
                row=(str(path.relative_to(base)),folder,"fixture-one","new",len(wire),st.st_mtime_ns,st.st_ino,st.st_dev)
                ib.execute("INSERT INTO source_index(rowid,relative_path,logical_folder,message_key,storage_state,size_bytes,mtime_ns,inode,device) VALUES(?,?,?,?,?,?,?,?,?)",(rid,*row));total+=len(wire)
                inbox=[x["id"] for x in client.call("Mailbox/get",{})["list"] if x.get("role")=="inbox"];check(len(inbox)==1,"fixture Inbox")
                token=write(w/(name+".token"),canonical({"id":client.aid,"secret":secret}))
                lanes.append({"account":name,"accountId":client.aid,"tokenFile":token,"boxes":{folder:inbox[0]},"custom":{}})
                manifest.append({"accountDigest":hashlib.sha256(client.aid.encode()).hexdigest(),"rows":[{"id":rid,"bytes":len(wire),"rowSha256":digest_row(row)}]})
                specpath=write(w/(name+".native"),canonical(specs[client.aid]))
                native.append({"accountId":client.aid,"specFile":specpath,"specFileSha256":digest(specs[client.aid]),"priorReceiptIdsSha256":prior_pin(client.aid,[])})
            ib.commit();ib.close();idx.chmod(0o600)
            original=w/"original.sqlite";j=sqlite3.connect(str(original));schema(j);uid_schema(j);j.close();original.chmod(0o600)
            staged=w/"staged.sqlite";shutil.copyfile(str(original),str(staged));staged.chmod(0o600)
            original_sha=private_digest(str(original)).hex();index_sha=private_digest(str(idx)).hex()
            ref=write(w/"ref.key",os.urandom(32));completion_path=str(w/"completion.json")
            # Independent synthetic rollback timer: exact two account/key IDs,
            # target container stop, network-only teardown. No bearer tokens
            # written to the timer invocation/command line.
            info=write(w/"rollback.json",canonical({"keys":[[x[0],x[1]] for x in keys],"motor":docker("inspect","hostei-migration-dest","--format","{{.Id}}"),"network":network,"gate":gate,"result":str(w/"rollback-result.json")}))
            script=w/"rollback.py"
            script.write_text("""import sys,json,subprocess,socket,os
sys.path.insert(0,%r)
from scoped_key_ci import raw,method
from jmap_stream_ci import check
p=json.load(open(sys.argv[1]));a=raw('Basic YWRtaW46Ym9vdHN0cmFwLXNlY3JldA==');a.api='/jmap/'
for aid,kid in p['keys']:
    before=method(a,'x:ApiKey/get',{'accountId':aid,'ids':[kid],'properties':['id']})[1]
    if before.get('list'):
        r=method(a,'x:ApiKey/set',{'accountId':aid,'destroy':[kid]})
        check(kid in r[1].get('destroyed',[]),'key revoke')
    after=method(a,'x:ApiKey/get',{'accountId':aid,'ids':[kid],'properties':['id']})[1]
    check(after.get('list')==[] and after.get('notFound')==[kid],'key not revoked')
subprocess.run(['docker','rm','-fv','hostei-fixture-gateway'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
subprocess.run(['docker','network','disconnect','-f',p['network'],'hostei-migration-dest'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
subprocess.run(['docker','network','rm',p['network']],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
absent=subprocess.run(['docker','inspect','hostei-fixture-gateway'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
netgone=subprocess.run(['docker','network','inspect',p['network']],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
motor=subprocess.check_output(['docker','inspect','hostei-migration-dest','--format','{{.Id}}'],text=True).strip()==p['motor']
try:
    x=socket.create_connection((p['gate'],8443),1);x.close();closed=False
except OSError:closed=True
check(absent and netgone and motor and closed,'cleanup readback')
fd=os.open(p['result'],os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
with os.fdopen(fd,'w') as f:json.dump({'keys_revoked':True,'gateway_absent':absent,'port_closed':closed,'rules_removed':netgone,'motor_unchanged':motor},f);f.flush();os.fsync(f.fileno())
"""%str(pathlib.Path(__file__).resolve().parent))
            script.chmod(0o600)
            subprocess.run(["systemd-run","--property=Type=oneshot","--unit="+unit,"--on-active="+str(cfg["expires"]-int(time.time()))+"s","/usr/bin/python3",str(script),info],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            check(subprocess.run(["systemctl","is-active","--quiet",unit+".timer"]).returncode==0,"fixture independent timer")
            # Actual outsider peer: TLS handshake from another internal IP must fail.
            outsider="import socket,ssl; s=socket.create_connection(('"+gate+"',8443),3); c=ssl.create_default_context(cafile='/cert'); c.wrap_socket(s,server_hostname='mail.example.org')"
            r=subprocess.run(["docker","run","--rm","--network",network,"-v",str(p/"tls.crt")+":/cert:ro","python:3.12-slim","python","-c",outsider],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            check(r.returncode!=0,"outsider TLS accepted")
            armed=write(w/"armed.json",canonical({"windowId":win,"sourceIp":source_ip,"peer":gate,"port":8443,"expires":cfg["expires"],"timerArmed":True,"outsiderDenied":True,"sourcePinVerified":True}))
            c={"windowId":win,"domain":"fixture.example","root":str(base),"index":str(idx),"originalJournal":str(original),"stagedJournal":str(staged),"sourceIp":source_ip,"peer":gate,"hostname":"mail.example.org","port":8443,"ca":str(p/"tls.crt"),"refKey":ref,"workUntil":cfg["work_until"],"drainUntil":cfg["drain_until"],"expires":cfg["expires"],"rollbackArmedEvidence":armed,"completionEvidence":completion_path,"lanes":lanes}
            config=write(w/"config.json",canonical(c))
            mf=write(w/"manifest.json",canonical({"windowId":win,"lanes":manifest}))
            approval={"windowId":win,"leafSha256":hashlib.sha256(ssl.PEM_cert_to_DER_cert((p/"tls.crt").read_text())).hexdigest(),"maxMessages":2,"maxBytes":total,"manifestFileSha256":hashlib.sha256(pathlib.Path(mf).read_bytes()).hexdigest(),"configSha256":hashlib.sha256(pathlib.Path(config).read_bytes()).hexdigest(),"indexSha256":index_sha,"originalJournalSha256":original_sha,"loadPolicy":{"minAvailableMiB":1024,"maxLoadPerCPU":2.0,"maxIOWaitPct":15.0}}
            ap=write(w/"approval.json",canonical(approval))
            na={"schema":1,"windowId":win,"configSha256":approval["configSha256"],"manifestFileSha256":approval["manifestFileSha256"],"accounts":native}
            nap=write(w/"native-approval.json",canonical(na));nap_sha=digest(na)
            combined=[{"account":l["accountDigest"],"ref":digest([x["id"],x["rowSha256"]]),"bytes":x["bytes"]} for l in manifest for x in l["rows"]]
            manifest_hash=digest(combined)
            # Fixture management relay at exact completion read. The source
            # launcher itself has no cleanup privilege; trigger independently
            # armed target callback only AFTER both exact lanes closed.
            original_sample=original_module.read_linux_sample
            def cleanup_read(path,*args):
                if path==completion_path and not os.path.exists(path):
                    rc=subprocess.run(["systemctl","start",unit+".service"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    if rc.returncode:
                        print("SYNTHETIC_CLEANUP_SERVICE",subprocess.check_output(["systemctl","show",unit+".service","-p","Result","-p","ExecMainStatus"],text=True).strip(),flush=True)
                        log=subprocess.run(["journalctl","-u",unit+".service","--no-pager","-n","20"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True).stdout
                        print("SYNTHETIC_CLEANUP_ERRORS", "\n".join(x for x in log.splitlines() if "Error:" in x or "Rejected:" in x or "Denied:" in x),flush=True)
                        raise RuntimeError("fixture independent cleanup failed")
                    out=json.loads((w/"rollback-result.json").read_bytes())
                    print("SYNTHETIC_CLEANUP_PROOF",json.dumps(out,sort_keys=True),flush=True)
                    check(all(out.values()),"independent cleanup")
                    with sqlite3.connect(str(staged)) as s:
                        verified=s.execute("SELECT count(*) FROM receipts WHERE state='verified'").fetchone()[0]
                        pending=s.execute("SELECT count(*) FROM receipts WHERE state!='verified'").fetchone()[0]
                    write(w/"completion.json",canonical({"window":win,**out,"verified":verified,"pending":pending,"manifest_hash":manifest_hash}))
                    print("SYNTHETIC_CLEANUP_LEDGER",verified,pending,flush=True)
                return original_read(path,*args)
            # Source service readiness is synthetic only; actual proc memory,
            # CPU, load/swap sampled by original sampler. No fake target proof.
            with patch.object(original_module,"read_linux_sample",lambda:original_sample(service=lambda n:n in ("postfix","dovecot"))),patch.object(launcher,"private_read",side_effect=cleanup_read):
                result=launch(config,ap,mf,nap,nap_sha)
            print("SYNTHETIC_FULL_LAUNCH_RESULT",json.dumps(result,sort_keys=True),flush=True)
            check(result["status"]=="WINDOW_LIMIT" and result["verified"]==2 and result["counts"]==[1,1] and result["bytes"]==total and result["errors"]==0,"full launch outcome")
            check(private_digest(str(original)).hex()==original_sha and private_digest(str(idx)).hex()==index_sha,"original changed")
            check(all(len(x.call("Email/query",{})["ids"])==2 for x in (a,b)),"native+imported multiplicity")
            print("PASS full explicit source launch two actual lanes, one native+one migrated each, copied ledger only, independent V4 cleanup and no duplicate",flush=True)
    finally:
        subprocess.run(["systemctl","stop",unit+".timer"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        hosts.write_bytes(hosts_before)
        shutil.rmtree(str(base))
