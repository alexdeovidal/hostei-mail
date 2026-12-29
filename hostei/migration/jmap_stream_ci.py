"""Exact server fixture JMAP upload/import, readback and delta. CI loopback only.
Never accepts URLs, tokens, user names or passwords from operator.
"""
import base64, datetime, hashlib, http.client, json, os, pathlib, sqlite3, tempfile, urllib.parse
from maildir_stream_fixture import *

HOST="127.0.0.1"; PORT=18080
CAP=["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"]
FIXTURE_USERS=("alice@example.org","bob@example.org")
if os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("HOSTEI_FIXTURE_ACCOUNTS")=="4":FIXTURE_USERS+=("carol@example.org","dave@example.org")
def guard_path(url):
    p=urllib.parse.urlsplit(url)
    check(((p.scheme=="http" and p.hostname in ("127.0.0.1","localhost") and p.port in (8080,18080)) or (p.scheme in ("http","https") and p.hostname=="mail.example.org" and p.port in (None,443,8080,18080))) and not p.username and not p.password and not p.fragment,"session URL outside fixture")
    # Only map the exact synthetic bootstrap authority to the fixed loopback socket.
    return p.path+("?" + p.query if p.query else "")

class Jmap:
    def __init__(self,user):
        check(user in FIXTURE_USERS and os.getenv("GITHUB_ACTIONS")=="true","CI-only fixture")
        self.auth="Basic "+base64.b64encode((user+":test-pass-123").encode()).decode()
        r=self.request("GET","/jmap/session")
        self.session=json.loads(r);self.aid=self.session["primaryAccounts"][CAP[1]]
        check(self.aid in self.session["accounts"] and self.session["accounts"][self.aid]["isPersonal"],"unexpected account")
        self.api=guard_path(self.session["apiUrl"])
        self.upload=guard_path(self.session["uploadUrl"].replace("{accountId}",self.aid))
    def request(self,method,path,body=None,headers=None,stream=None,length=None):
        c=http.client.HTTPConnection(HOST,PORT,timeout=90)
        try:
            h={"Authorization":self.auth,**(headers or {})}
            if stream is not None:
                c.putrequest(method,path);h["Content-Length"]=str(length)
                for k,v in h.items(): c.putheader(k,v)
                c.endheaders()
                n=0; sha=hashlib.sha256()
                while chunk:=stream.read(BLOCK):
                    c.send(chunk);n+=len(chunk);sha.update(chunk)
                check(n==length,"stream size mismatch")
            else:c.request(method,path,body,headers=h)
            r=c.getresponse();check(200<=r.status<300,"fixture HTTP status "+str(r.status))
            return r.read()
        finally:c.close()
    def call(self,name,args):
        response=json.loads(self.request("POST",self.api,json.dumps({"using":CAP,"methodCalls":[[name,{"accountId":self.aid,**args},"c"]]}).encode(),{"Content-Type":"application/json"}))
        out=response["methodResponses"][0]
        check(out[0]==name and out[2]=="c","JMAP method rejected")
        return out[1]
    def mailbox(self,name):
        boxes=self.call("Mailbox/get",{})["list"];matches=[x for x in boxes if x["name"]==name and x.get("parentId") is None]
        check(len(matches)<=1,"ambiguous mailbox")
        if matches:return matches[0]["id"]
        result=self.call("Mailbox/set",{"create":{"x":{"name":name,"isSubscribed":True}}})
        check("x" in result.get("created",{}),"mailbox creation failed");return result["created"]["x"]["id"]
    def keywords(self,flags):
        standard={"\\Seen":"$seen","\\Answered":"$answered","\\Flagged":"$flagged","\\Draft":"$draft"}
        return {standard.get(f,f.lower()):True for f in json.loads(flags)}
    def import_msg(self,folder,stream,size,stamp,flags):
        b=json.loads(self.request("POST",self.upload,headers={"Content-Type":"message/rfc822"},stream=stream,length=size))
        check(b["size"]==size,"upload size mismatch")
        received=datetime.datetime.fromtimestamp(stamp,datetime.timezone.utc).isoformat().replace("+00:00","Z")
        r=self.call("Email/import",{"emails":{"x":{"blobId":b["blobId"],"mailboxIds":{folder:True},"keywords":self.keywords(flags),"receivedAt":received}}})
        check("x" in (r.get("created") or {}),"Email/import rejected: "+str((r.get("notCreated") or {}).get("x",{}).get("type","unknown")))
        return r["created"]["x"]["id"]
    def get(self,id):
        r=self.call("Email/get",{"ids":[id],"properties":["id","blobId","mailboxIds","keywords","receivedAt","size"]})
        check(len(r["list"])==1 and not r.get("notFound"),"missing imported email")
        return r["list"][0]
    def verify(self,id,folder,size,sha,stamp,flags):
        e=self.get(id); check(e["mailboxIds"]=={folder:True},"folder mismatch")
        k={key.lower():v for key,v in e["keywords"].items() if key.lower() not in ("$hasattachment","$hasnoattachment")}
        check(k==self.keywords(flags),"keyword mismatch")
        check(datetime.datetime.fromisoformat(e["receivedAt"].replace("Z","+00:00")).timestamp()==stamp,"receivedAt mismatch")
        path=self.session["downloadUrl"].replace("{accountId}",self.aid).replace("{blobId}",e["blobId"]).replace("{name}","fixture.eml").replace("{type}","message%2Frfc822")
        c=http.client.HTTPConnection(HOST,PORT,timeout=90)
        try:
            c.request("GET",guard_path(path),headers={"Authorization":self.auth})
            r=c.getresponse();check(r.status==200,"blob readback failed"); h=hashlib.sha256();n=0
            while chunk:=r.read(BLOCK):h.update(chunk);n+=len(chunk)
            check(n==size and h.hexdigest()==sha,"wire digest mismatch")
        finally:c.close()
    def update_flags(self,id,flags):
        r=self.call("Email/set",{"update":{id:{"keywords":self.keywords(flags)}}})
        check(id in r.get("updated",{}),"flag update failed")

def main():
    check(os.getenv("GITHUB_ACTIONS")=="true","CI only")
    with tempfile.TemporaryDirectory() as d:
        root=pathlib.Path(d)
        # Receipt journal is private in CI. On uncertainty, pending stays pending;
        # do not resend automatically. No remote destructive operations.
        db=sqlite3.connect(root/"receipts.sqlite")
        db.execute("CREATE TABLE receipt(account TEXT, uid TEXT, id TEXT, sha TEXT, stamp INTEGER, size INTEGER, flags TEXT, PRIMARY KEY(account,uid))")
        clients={u:Jmap(u) for u in FIXTURE_USERS}
        folders={u:clients[u].mailbox("Imported fixture") for u in clients}
        for i,(u,c) in enumerate(clients.items()):
            path=root/("box"+str(i));path.mkdir()
            for loc in ("new","cur"): (path/loc).mkdir()
            data=b"From: fixture@example.invalid\r\nTo: recipient@example.invalid\r\nSubject: synthetic\r\n\r\n"+b"x"*(BLOCK*2)
            for name in ("item1","item2"):
                p=path/"new"/name;p.write_bytes(data);os.utime(p,(1700000000,1700000000))
        def pass_once():
            outcomes=collections.Counter()
            for i,(u,c) in enumerate(clients.items()):
                source=root/("box"+str(i));fd=os.open(source,os.O_DIRECTORY|os.O_NOFOLLOW)
                try:
                    for loc in ("new","cur"):
                        with dirfd(fd,loc) as sub:
                            for name in os.listdir(sub):
                                uid,size,stamp,sha,flags,sig=scan_file(sub,name,{"a":"customer"})
                                prior=db.execute("SELECT id,sha,stamp,size,flags FROM receipt WHERE account=? AND uid=?",(u,uid)).fetchone()
                                if prior:
                                    check(prior[0] is not None and prior[1:4]==(sha,stamp,size),"unknown receipt or changed content")
                                    if prior[4]!=flags:
                                        c.update_flags(prior[0],flags);c.verify(prior[0],folders[u],size,sha,stamp,flags)
                                        with db:db.execute("UPDATE receipt SET flags=? WHERE account=? AND uid=?",(flags,u,uid))
                                        outcomes["flags"]+=1
                                    else:
                                        c.verify(prior[0],folders[u],size,sha,stamp,flags);outcomes["same"]+=1
                                else:
                                    with db:db.execute("INSERT INTO receipt VALUES(?,?,NULL,?,?,?,?)",(u,uid,sha,stamp,size,flags))
                                    with regular(sub,name) as (stream,s):
                                        check(signature(s)==sig,"source changed")
                                        id=c.import_msg(folders[u],stream,size,stamp,flags)
                                        check(signature(os.fstat(stream.fileno()))==sig,"source changed during upload")
                                    c.verify(id,folders[u],size,sha,stamp,flags)
                                    with db:db.execute("UPDATE receipt SET id=? WHERE account=? AND uid=?",(id,u,uid))
                                    outcomes["new"]+=1
                finally:os.close(fd)
            return outcomes
        check(pass_once()=={"new":4},"initial import")
        check(pass_once()=={"same":4},"idempotence")
        (root/"box0"/"new"/"item1").rename(root/"box0"/"cur"/"item1:2,Sa")
        p=root/"box1"/"new"/"delta";p.write_bytes(b"Subject: delta\r\n\r\nnew");os.utime(p,(1700000001,1700000001))
        check(pass_once()=={"same":3,"flags":1,"new":1},"delta")
        check(pass_once()=={"same":5},"repeated delta")
        for u,c in clients.items():
            expected=set(x[0] for x in db.execute("SELECT id FROM receipt WHERE account=?",(u,)))
            rows=c.call("Email/query",{"filter":{"inMailbox":folders[u]}})["ids"]
            check(set(rows)==expected and len(rows)==len(expected),"destination multiplicity mismatch")
        print("PASS: two synthetic mailboxes, real JMAP wire upload/import/download, duplicate MIME, date, flags, new-to-cur delta and exact readback.")
if __name__=="__main__":main()
