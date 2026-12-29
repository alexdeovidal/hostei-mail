"""Pinned HTTPS JMAP transport for indexed runner. No hardcoded production
hosts, keys or server data. Operator supplies a protected, independently verified
configuration and a dedicated ephemeral CA pin. Python 3.6 compatible.
"""
import datetime,hashlib,http.client,json,os,re,ssl,urllib.parse
BLOCK=1024*1024
CAP=["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"]
def require(test):
    if not test:raise RuntimeError("migration transport verification failed")
class PinnedJmap:
    def __init__(self,hostname,port,peer_ip,ca_file,account_id,secret):
        require(re.fullmatch(r"[a-z0-9.-]+",hostname) and type(port)==int and 1024<=port<=65535)
        require(re.fullmatch(r"[A-Za-z0-9_-]+",account_id) and secret.startswith("API_"))
        self.hostname=hostname; self.port=port;self.peer=peer_ip;self.auth="Bearer "+secret
        self.context=ssl.create_default_context(cafile=ca_file)
        # CA file is isolated from system trust; hostname verification remains ON.
        require(self.context.check_hostname and self.context.verify_mode==ssl.CERT_REQUIRED)
        self.session=json.loads(self.request("GET","/jmap/session"))
        self.aid=self.session["primaryAccounts"][CAP[1]]
        require(self.aid==account_id and set(self.session["accounts"])=={account_id})
        self.api=self.path(self.session["apiUrl"])
        self.upload=self.path(self.session["uploadUrl"].replace("{accountId}",self.aid))
        require(self.api=="/jmap/" and self.upload.rstrip("/")=="/jmap/upload/"+self.aid)
        self.max_upload=self.session["capabilities"][CAP[0]]["maxSizeUpload"]
    def path(self,url):
        p=urllib.parse.urlsplit(url)
        require(p.scheme=="https" and p.hostname==self.hostname and p.port in (None,443,self.port) and not p.username and not p.password and not p.fragment and p.path.startswith("/jmap/") and ".." not in p.path)
        return p.path+("?" + p.query if p.query else "")
    def connection(self):
        c=http.client.HTTPSConnection(self.hostname,self.port,context=self.context,timeout=90)
        c.connect()
        require(c.sock.getpeername()[0]==self.peer and c.sock.version() in ("TLSv1.2","TLSv1.3"))
        return c
    def request(self,method,path,body=None,headers=None,stream=None,length=None):
        c=self.connection()
        try:
            h={"Authorization":self.auth,"Host":self.hostname+":"+str(self.port),**(headers or {})}
            if stream is not None:
                require(0<length<=min(self.max_upload,128*1024*1024))
                c.putrequest(method,path,skip_host=True);h["Content-Length"]=str(length)
                for k,v in h.items():c.putheader(k,v)
                c.endheaders()
                n=0
                while True:
                    b=stream.read(BLOCK)
                    if not b:break
                    c.send(b);n+=len(b)
                require(n==length)
            else:c.request(method,path,body=body,headers=h)
            r=c.getresponse()
            if not 200<=r.status<300:raise RuntimeError("JMAP HTTP "+str(r.status))
            data=r.read(4*1024*1024+1);require(len(data)<=4*1024*1024)
            return data
        finally:c.close()
    def call(self,name,args):
        req={"using":CAP,"methodCalls":[[name,{"accountId":self.aid,**args},"c"]]}
        r=json.loads(self.request("POST",self.api,json.dumps(req).encode(),{"Content-Type":"application/json"}))
        out=r["methodResponses"][0];require(out[0]==name and out[2]=="c")
        return out[1]
    def get(self,mid):
        r=self.call("Email/get",{"ids":[mid],"properties":["id","blobId","mailboxIds","keywords","receivedAt","size"]})
        require(len(r["list"])==1 and not r.get("notFound"))
        return r["list"][0]
    def digest_download(self,url):
        path=self.path(url);c=self.connection()
        try:
            c.request("GET",path,headers={"Authorization":self.auth,"Host":self.hostname+":"+str(self.port)})
            r=c.getresponse();require(r.status==200)
            n=0;h=hashlib.sha256()
            while True:
                b=r.read(BLOCK)
                if not b:break
                n+=len(b);require(n<=128*1024*1024);h.update(b)
            return n,h.hexdigest()
        finally:c.close()
