"""Exact hardened fixture behind isolated source-IP TLS gateway."""
import datetime,hashlib,http.client,io,json,os,pathlib,ssl,subprocess,tempfile,time,urllib.parse
from concurrent.futures import ThreadPoolExecutor
from jmap_stream_ci import Jmap,CAP,check
from scoped_key_ci import raw,method,create,PERMS

def docker(*args):
    return subprocess.run(["docker",*args],check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True).stdout.strip()
NETWORK="hostei-migration-gateway-net"
GATE="172.28.199.2"; BACKEND="172.28.199.3"; SOURCE="172.28.199.1"

class GatewayClient(Jmap):
    def __init__(self,key,cert,aid):
        self.auth="Bearer "+key
        self.ctx=ssl.create_default_context(cafile=str(cert))
        self.session=json.loads(self.request("GET","/jmap/session"))
        self.aid=self.session["primaryAccounts"][CAP[1]]
        check(self.aid==aid and set(self.session["accounts"])=={aid},"wrong account")
        self.api="/jmap/"
        self.upload=urllib.parse.urlsplit(self.session["uploadUrl"].replace("{accountId}",aid)).path
    def conn(self):
        return http.client.HTTPSConnection(GATE,8443,timeout=30,context=self.ctx)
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
    try:
        docker("network","connect","--ip",BACKEND,NETWORK,"hostei-migration-dest")
        kid,secret=create(admin,alice.aid,GATE+"/32",3600)
        # An ordinary direct/other proxy peer cannot use this credential.
        from scoped_key_ci import unauthorized
        check(unauthorized(secret),"public path accepted gateway credential")
        with tempfile.TemporaryDirectory() as tmp:
            p=pathlib.Path(tmp); p.chmod(0o755)
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=mail.example.org","-addext","subjectAltName=DNS:mail.example.org,IP:"+GATE,"-keyout",str(p/"tls.key"),"-out",str(p/"tls.crt")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            (p/"tls.key").chmod(0o644) # disposable fixture only; production 0400 owned by runtime UID
            (p/"config.json").write_text(json.dumps({"source_ip":SOURCE,"backend_ip":BACKEND,"backend_port":8080,"backend_host":"mail.example.org","host_header":"mail.example.org:8443","accounts":[alice.aid],"expires":time.time()+900,"port":8443}))
            image=docker("image","inspect","python:3.12-slim","--format","{{.Id}}")
            print("Synthetic gateway runtime image:",image)
            docker("run","-d","--name","hostei-fixture-gateway","--network",NETWORK,"--ip",GATE,"--user","2000:2000","--cap-drop","ALL","--security-opt","no-new-privileges","--read-only","-v",str(p)+":/run/migration:ro","-v",str(pathlib.Path(__file__).with_name("scoped_https_gateway.py").resolve())+":/gateway.py:ro",image,"python","-B","/gateway.py")
            last=None
            for _ in range(20):
                try:c=GatewayClient(secret,p/"tls.crt",alice.aid);break
                except (OSError,http.client.HTTPException) as e:last=e;time.sleep(1)
            else:raise RuntimeError("gateway failed to start")
            folder=c.mailbox("TLS gateway fixture");data=b"Subject: fixture\r\n\r\n"+b"x"*(1024*1024)
            mid=c.import_msg(folder,io.BytesIO(data),len(data),1700000000,'[]')
            check(c.digest(mid)==hashlib.sha256(data).hexdigest(),"readback digest mismatch")
            # Four independent TLS sockets, same read-only client object. Each
            # stream still uses the isolated per-account token and exact peer.
            with ThreadPoolExecutor(max_workers=4) as pool:
                blobs=list(pool.map(lambda _:json.loads(c.request("POST",c.upload,headers={"Content-Type":"message/rfc822"},stream=io.BytesIO(data),length=len(data))),range(4)))
            check(all(b["size"]==len(data) for b in blobs),"parallel upload size")
            created=c.call("Email/import",{"emails":{str(i):{"blobId":b["blobId"],"mailboxIds":{folder:True},"keywords":{},"receivedAt":"2023-11-14T22:13:20Z"} for i,b in enumerate(blobs)}})["created"]
            mids=[v["id"] for v in created.values()]
            check(len(set(mids))==4,"parallel distinct message IDs")
            with ThreadPoolExecutor(max_workers=4) as pool:
                sums=list(pool.map(c.digest,mids))
            check(sums==[hashlib.sha256(data).hexdigest()]*4,"parallel exact wire readback")
            check(len(c.call("Email/query",{"filter":{"inMailbox":folder}})["ids"])==5,"parallel multiplicity")
            print("PASS four parallel pinned TLS uploads and exact MIME readbacks")
            class SyntheticReader:
                def __init__(self,n):
                    self.n=n;self.head=b"Subject: synthetic oversize MIME\r\nContent-Type: text/plain\r\n\r\n";self.sha=hashlib.sha256()
                def read(self,n):
                    m=min(n,self.n)
                    if not m:return b""
                    h=self.head[:m];self.head=self.head[len(h):]
                    k=m-len(h);b=h+(b"x"*76+b"\r\n")*(k//78)+b"x"*(k%78)
                    self.n-=len(b);self.sha.update(b);return b
            bigsize=100*1024*1024-1
            # Ordinary key still enforces its engine max upload; no global setting changed.
            try:c.request("POST",c.upload,headers={"Content-Type":"message/rfc822"},stream=SyntheticReader(51*1024*1024),length=51*1024*1024)
            except Exception:pass
            else:raise RuntimeError("ordinary key accepted oversized fixture")
            lk,ls=create(admin,alice.aid,GATE+"/32",300,PERMS+("unlimitedUploads",))
            large=GatewayClient(ls,p/"tls.crt",alice.aid)
            try:
                reader=SyntheticReader(bigsize);blob=json.loads(large.request("POST",large.upload,headers={"Content-Type":"message/rfc822"},stream=reader,length=bigsize))
                check(reader.n==0 and blob["size"]==bigsize,"large upload size")
                result=large.call("Email/import",{"emails":{"x":{"blobId":blob["blobId"],"mailboxIds":{folder:True},"keywords":{"$seen":True},"receivedAt":"2023-11-14T22:13:20Z"}}})
                check("x" in (result.get("created") or {}),"large import rejected: "+str((result.get("notCreated") or {}).get("x",{}).get("type","unknown")))
                largeid=result["created"]["x"]["id"];e=large.get(largeid)
                url=large.session["downloadUrl"].replace("{accountId}",large.aid).replace("{blobId}",e["blobId"]).replace("{name}","fixture.eml").replace("{type}","message%2Frfc822")
                u=urllib.parse.urlsplit(url);conn=large.conn()
                try:
                    conn.request("GET",u.path+("?"+u.query if u.query else ""),headers={"Host":"mail.example.org:8443","Authorization":large.auth});resp=conn.getresponse();check(resp.status==200,"large readback HTTP")
                    h=hashlib.sha256();n=0
                    while True:
                        b=resp.read(1024*1024)
                        if not b:break
                        n+=len(b);h.update(b)
                    check(n==bigsize and h.hexdigest()==reader.sha.hexdigest(),"large wire digest mismatch")
                finally:conn.close()
                check(e["keywords"].get("$seen") and e["receivedAt"]=="2023-11-14T22:13:20Z","large metadata")
                print("PASS per-account expiring unlimitedUploads key streamed and imported 100 MiB minus one byte, exact wire hash/flags/date; ordinary key rejected >50 MB")
            finally:
                out=method(admin,"x:ApiKey/set",{"accountId":alice.aid,"destroy":[lk]});check(lk in out[1].get("destroyed",[]),"large key revoke failed")
            def bad_method(name,args):
                body=json.dumps({"using":CAP,"methodCalls":[[name,args,"c"]]}).encode()
                check(c.bad("/jmap/",body)==403,"forbidden method got through")
            bad_method("Email/query",{"accountId":bob.aid})
            bad_method("x:Account/query",{"accountId":alice.aid})
            bad_method("EmailSubmission/set",{"accountId":alice.aid,"create":{"x":{"emailId":mid}}})
            bad_method("Email/set",{"accountId":alice.aid,"destroy":[mid]})
            check(c.bad("/admin")==403,"admin path allowed")
            check(c.bad("/jmap/download/"+bob.aid+"/fake/fixture.eml")==403,"cross-account blob path allowed")
            probe="import ssl,http.client\ntry:\n c=http.client.HTTPSConnection('"+GATE+"',8443,timeout=4,context=ssl.create_default_context(cafile='/cert')); c.request('GET','/jmap/session',headers={'Host':'mail.example.org:8443','Authorization':'Bearer API_fake','X-Forwarded-For':'"+SOURCE+"'}); r=c.getresponse(); assert r.status==403; print('OUTSIDER_DENIED_HTTP')\nexcept (ssl.SSLError,ConnectionResetError,http.client.RemoteDisconnected,BrokenPipeError): print('OUTSIDER_DENIED_TLS')"
            result=subprocess.run(["docker","run","--rm","--network",NETWORK,"--ip","172.28.199.4","-v",str(p/"tls.crt")+":/cert:ro",image,"python","-c",probe],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            if result.returncode!=0:print("SYNTHETIC_OUTSIDER_ERROR",result.returncode,result.stderr.decode(errors="replace")[-1000:])
            check(result.returncode==0 and result.stdout.strip() in (b"OUTSIDER_DENIED_TLS",b"OUTSIDER_DENIED_HTTP"),"unexpected outsider outcome")
            print("PASS exact engine: isolated gateway peer, TLS CA verification, wire readback, denied other peer, spoofed forwarding header, cross-account, admin, send and destroy")
            out=method(admin,"x:ApiKey/set",{"accountId":alice.aid,"destroy":[kid]})
            check(kid in out[1].get("destroyed",[]),"revoke failed")
    finally:
        subprocess.run(["docker","rm","-f","hostei-fixture-gateway"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(["docker","network","disconnect",NETWORK,"hostei-migration-dest"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(["docker","network","rm",NETWORK],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
if __name__=="__main__":main()
