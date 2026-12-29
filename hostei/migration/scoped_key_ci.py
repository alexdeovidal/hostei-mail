"""Synthetic-only proof: a narrow temporary key scoped to one account.
Never accepts real endpoint, account, token, or message data.
"""
import base64, datetime, hashlib, http.client, io, json, os, time
from jmap_stream_ci import Jmap, CAP, guard_path, check

SCAP=CAP+["urn:stalwart:jmap"]
PERMS=("authenticate","jmapBlobGet","jmapBlobUpload","jmapEmailGet","jmapEmailQuery","jmapEmailImport","jmapEmailUpdate","jmapMailboxGet","jmapMailboxCreate","jmapMailboxUpdate")
def method(client,name,args):
    req={"using":SCAP,"methodCalls":[[name,args,"c"]]}
    out=json.loads(client.request("POST",client.api,json.dumps(req).encode(),{"Content-Type":"application/json"}))["methodResponses"][0]
    return out
def session(client):
    client.session=json.loads(client.request("GET","/jmap/session"))
    client.aid=client.session["primaryAccounts"][CAP[1]]
    client.api=guard_path(client.session["apiUrl"])
    client.upload=guard_path(client.session["uploadUrl"].replace("{accountId}",client.aid))
    return client
def raw(auth):
    c=Jmap.__new__(Jmap);c.auth=auth;return c
def expire(delta):
    return (datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=delta)).isoformat(timespec="seconds").replace("+00:00","Z")
def create(admin,aid,ip,seconds,permissions=PERMS):
    out=method(admin,"x:ApiKey/set",{"accountId":aid,"create":{"x":{"description":"synthetic migration scoped key","expiresAt":expire(seconds),"allowedIps":{ip:True},"permissions":{"@type":"Replace","permissions":{p:True for p in permissions}}}}})
    check(out[0]=="x:ApiKey/set","key creation method rejected: "+str(out[1].get("type","unknown")))
    created=(out[1].get("created") or {}).get("x")
    check(created is not None,"key creation rejected: "+str((out[1].get("notCreated") or {}).get("x",{}).get("type","unknown")))
    check(created.get("secret","").startswith("API_"),"unexpected credential format")
    return created["id"],created["secret"]
def unauthorized(secret):
    c=http.client.HTTPConnection("127.0.0.1",18080,timeout=10)
    try:
        c.request("GET","/jmap/session",headers={"Authorization":"Bearer "+secret})
        r=c.getresponse();r.read()
        return r.status in (401,403)
    finally:c.close()
def main():
    check(os.getenv("GITHUB_ACTIONS")=="true","fixture only")
    alice=Jmap("alice@example.org");bob=Jmap("bob@example.org")
    admin=raw("Basic "+base64.b64encode(b"admin:bootstrap-secret").decode());admin.api=alice.api
    ip=os.environ["FIXTURE_SOURCE_IP"]+"/32"
    kid,secret=create(admin,alice.aid,ip,3600)
    token=session(raw("Bearer "+secret));check(token.aid==alice.aid and bob.aid not in token.session["accounts"],"token account boundary")
    folder=token.mailbox("Scoped import")
    data=b"Subject: scoped fixture\r\n\r\nfixture"
    flags='["\\\\Seen"]'
    mid=token.import_msg(folder,io.BytesIO(data),len(data),1700000000,flags)
    token.verify(mid,folder,len(data),hashlib.sha256(data).hexdigest(),1700000000,flags)
    token.update_flags(mid,'[]')
    token.verify(mid,folder,len(data),hashlib.sha256(data).hexdigest(),1700000000,'[]')
    other=method(token,"Email/query",{"accountId":bob.aid})
    check(other[0]=="error","cross-account query succeeded")
    methods=[("x:Account/query",{}),("x:ApiKey/set",{"create":{"bad":{"description":"forbidden"}}}),("EmailSubmission/set",{"accountId":alice.aid,"create":{"bad":{"emailId":mid}}})]
    for name,args in methods:
        out=method(token,name,args)
        check(out[0]=="error" or bool(out[1].get("notCreated")),"privileged method not denied")
    out=method(token,"Email/set",{"accountId":alice.aid,"destroy":[mid]})
    check(out[0]=="error" or mid in (out[1].get("notDestroyed") or {}),"destroy not denied")
    token.get(mid)
    otherkid,othersecret=create(admin,alice.aid,"203.0.113.1/32",3600)
    check(unauthorized(othersecret),"wrong IP accepted")
    out=method(admin,"x:ApiKey/set",{"accountId":alice.aid,"destroy":[kid,otherkid]})
    check(set(out[1].get("destroyed") or [])=={kid,otherkid},"revocation failed")
    for _ in range(30):
        if unauthorized(secret):break
        time.sleep(1)
    else:raise RuntimeError("revoked key remains authenticated")
    check(Jmap("alice@example.org").aid==alice.aid,"original credential changed")
    print("PASS: exact hardened runtime; per-account expiring/IP-scoped restricted key; import and digest; denied cross-account, admin, send and destroy; revoked; original credential preserved.")
if __name__=="__main__":main()
