"""Local target adapter candidate. No default CLI or deployment. Operates only
on validated private per-window plan, uses fixed local commands + loopback
Stalwart admin, no credential in argv/console. Actual scope must be authorized.
"""
import base64,http.client,json,os,pathlib,re,sqlite3,stat,subprocess,selectors,time,hashlib
from envelope_job import private_read
from source_stream_contract import require
from autonomous_target_cleanup import validate,revoke,verify

def command(args,limit=2*1024*1024,timeout=30):
    p=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    deadline=time.monotonic()+timeout;data=bytearray()
    try:
        with selectors.DefaultSelector() as s:
            s.register(p.stdout,selectors.EVENT_READ)
            while True:
                remain=deadline-time.monotonic();require(remain>0 and bool(s.select(remain)),"command deadline")
                b=os.read(p.stdout.fileno(),min(8192,limit+1-len(data)))
                if not b:break
                data.extend(b);require(len(data)<=limit,"command output bound")
        require(p.wait(timeout=max(0.1,deadline-time.monotonic()))==0,"local command failed")
        return bytes(data).decode()
    finally:
        if p.poll() is None:p.kill();p.wait()
        p.stdout.close()

class LocalOps:
    def __init__(self,plan,config,execute=command,call=None):
        self.plan=validate(plan);self.exec=execute;self.call_override=call
        require(type(config)==dict and set(config)=={"adminFile","adminUsername","receiptFile","adminPort"} and config["adminPort"]==18080,"local management scope")
        self.config=config
        require(all(pathlib.Path(config[x]).is_absolute() and pathlib.Path(config[x]).resolve()==pathlib.Path(config[x]) for x in ("adminFile","receiptFile")),"private paths")
    def docker(self,*args):return self.exec(["/usr/bin/docker",*args])
    def _container_exists(self,uid):
        ids=[x for x in self.docker("ps","-a","--filter","id="+uid,"--no-trunc","--format","{{.ID}}").splitlines() if x]
        require(ids in ([],[uid]),"container scope");return bool(ids)
    def gateway(self,uid):
        require(uid==self.plan["gatewayId"],"gateway scope")
        if not self._container_exists(uid):return None
        row=self.docker("container","inspect","--format",'{{json .Id}}|{{json .Image}}|{{json (index .Config.Labels "hostei.migration.window")}}',uid).strip()
        a,b,c=map(json.loads,row.split("|"));return {"id":a,"image":b,"window":c}
    def network(self,uid):
        require(uid==self.plan["networkId"],"network scope")
        ids=[x for x in self.docker("network","ls","--filter","id="+uid,"--no-trunc","--format","{{.ID}}").splitlines() if x]
        require(ids in ([],[uid]),"network list scope")
        if not ids:return None
        row=self.docker("network","inspect","--format",'{{json .Id}}|{{json (index .Labels "hostei.migration.window")}}|{{json .Containers}}',uid).strip()
        a,b,c=map(json.loads,row.split("|"));return {"id":a,"window":b,"members":list((c or {}).keys())}
    def rules(self,family,table,chain):
        require(any((r["family"],r["table"],r["chain"])==(family,table,chain) for r in self.plan["rules"]),"nft scope")
        raw=self.exec(["/usr/sbin/nft","-j","-a","list","chain",family,table,chain]);doc=json.loads(raw)
        return [x["rule"] for x in doc["nftables"] if "rule" in x]
    def remove_gateway(self,uid):
        require(uid==self.plan["gatewayId"],"gateway scope");self.docker("container","rm","-f",uid)
    def remove_rule(self,family,table,chain,handle):
        require(any((r["family"],r["table"],r["chain"],r["handle"])==(family,table,chain,handle) for r in self.plan["rules"]),"nft rule scope")
        self.exec(["/usr/sbin/nft","delete","rule",family,table,chain,"handle",str(handle)])
    def disconnect(self,network,motor):
        require(network==self.plan["networkId"] and motor==self.plan["motorId"],"network disconnect scope")
        self.docker("network","disconnect",network,motor)
    def remove_network(self,network):
        require(network==self.plan["networkId"],"network scope");self.docker("network","rm",network)
    def listener_count(self,port):
        require(port==self.plan["port"],"listener scope")
        return len(self.exec(["/usr/bin/ss","-H","-lnt","sport","=",":"+str(port)]).splitlines())
    def motor_running(self,uid):
        require(uid==self.plan["motorId"],"motor scope")
        if not self._container_exists(uid):return False
        a,b=map(json.loads,self.docker("container","inspect","--format","{{json .Id}}|{{json .State.Running}}",uid).strip().split("|"))
        return a==uid and b is True
    def _api(self,method,account,key):
        require(method in ("x:ApiKey/get","x:ApiKey/set") and {"accountId":account,"keyId":key} in self.plan["keys"],"key operation scope")
        args={"accountId":account,"ids":[key],"properties":["id"]} if method.endswith("/get") else {"accountId":account,"destroy":[key]}
        if self.call_override:return self.call_override(method,args)
        raw=private_read(self.config["adminFile"],65536).decode()
        u=re.findall(r"(?m)^[ \t]*username:[ \t]*(.+)$",raw);k=re.findall(r"(?m)^[ \t]*secret:[ \t]*(.+)$",raw)
        require(len(u)==len(k)==1,"existing local bootstrap schema")
        user=u[0].strip().strip("\"'");secret=k[0].strip().strip("\"'")
        require(user==self.config["adminUsername"] and 16<=len(secret)<=512 and not any(x in secret for x in "\r\n\t"),"existing local identity")
        auth="Basic "+base64.b64encode((user+":"+secret).encode()).decode()
        del raw,u,k,user,secret
        p=http.client.HTTPConnection("127.0.0.1",self.config["adminPort"],timeout=10)
        try:
            p.request("POST","/jmap/",body=json.dumps({"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail","urn:stalwart:jmap"],"methodCalls":[[method,args,"scope"]]}),headers={"Authorization":auth,"Content-Type":"application/json"})
            r=p.getresponse();require(r.status==200,"local API denied");raw=r.read(65537);require(len(raw)<=65536,"API response bound");x=json.loads(raw)["methodResponses"];require(len(x)==1 and x[0][0]==method and x[0][2]=="scope","exact API response");return x[0][1]
        finally:p.close()
    def key_present(self,account,key):
        x=self._api("x:ApiKey/get",account,key);require(type(x)==dict and x.get("accountId")==account and isinstance(x.get("list"),list) and isinstance(x.get("notFound"),list),"key readback")
        if x["list"]==[] and x["notFound"]==[key]:return False
        require(x["list"]==[{"id":key}] and not x["notFound"],"key readback unexpected")
        return True
    def destroy_key(self,account,key):
        x=self._api("x:ApiKey/set",account,key);require(x.get("accountId")==account and x.get("destroyed")==[key],"key revoke unconfirmed")
    def receipt_counts(self):
        p=pathlib.Path(self.config["receiptFile"]);s=p.lstat();a=p.parent.parent.stat()
        require(stat.S_ISREG(s.st_mode) and stat.S_ISDIR(a.st_mode) and a.st_uid==0 and not a.st_mode&0o077 and p.resolve()==p,"protected target ledger")
        j=sqlite3.connect(p.as_uri()+"?mode=ro",uri=True)
        try:
            require(j.execute("pragma quick_check").fetchone()==("ok",),"receipt integrity")
            rows=j.execute("select account,state,count(*) from envelope group by account,state").fetchall();allowed={x["accountId"] for x in self.plan["keys"]}
            require(all(a in allowed and type(n)==int and n>=0 for a,s,n in rows),"receipt account scope")
            return sum(n for a,s,n in rows if s=="verified"),sum(n for a,s,n in rows if s!="verified")
        finally:j.close()

def load_state(path,expected_sha):
    raw=private_read(path,32768);require(hashlib.sha256(raw).hexdigest()==expected_sha,"state digest")
    o=json.loads(raw);require(set(o)=={"plan","config"},"exact state")
    return validate(o["plan"]),o["config"]

def revoke_exact(path,expected_sha):
    p,c=load_state(path,expected_sha);return revoke(p,LocalOps(p,c))
def verify_exact(path,expected_sha):
    p,c=load_state(path,expected_sha);return verify(p,LocalOps(p,c))
