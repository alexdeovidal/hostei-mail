"""Prove stored data for a synthetic account with no login password.
The account is not fully suspended until the temporary isolated key is revoked.
No real secrets or customer mail; fixture only.
"""
import base64,hashlib,http.client,imaplib,json,os,ssl,time,pathlib
from scoped_key_ci import raw,method,create,session,unauthorized
from jmap_stream_ci import Jmap,check
from imap_append_key_ci import Imap,Literal,append,digest,PERMS
USERNAME="locked-fixture@example.org"
def ordinary_denied(cert):
    for password in ("","intentionally-wrong-fixture","test-pass-123"):
        c=http.client.HTTPConnection("127.0.0.1",18080,timeout=10)
        try:
            auth="Basic "+base64.b64encode((USERNAME+":"+password).encode()).decode()
            c.request("GET","/jmap/session",headers={"Authorization":auth});r=c.getresponse();r.read()
            check(r.status in (401,403),"passwordless ordinary HTTP authentication accepted")
        finally:c.close()
        i=Imap("mail.example.org",22143,timeout=15)
        try:
            check(i.starttls(ssl.create_default_context(cafile=str(cert)))[0]=="OK","fixture TLS")
            try:i.login(USERNAME,password)
            except imaplib.IMAP4.error:pass
            else:raise RuntimeError("passwordless ordinary IMAP authentication accepted")
        finally:
            try:i.logout()
            except Exception:pass
def main():
    check(os.getenv("GITHUB_ACTIONS")=="true","CI only")
    alice=Jmap("alice@example.org");admin=raw("Basic YWRtaW46Ym9vdHN0cmFwLXNlY3JldA==");admin.api=alice.api
    domain=os.environ["FIXTURE_DOMAIN_ID"]
    ans=method(admin,"x:Account/set",{"create":{"locked":{"@type":"User","name":"locked-fixture","domainId":domain,"credentials":{},"permissions":{"@type":"Merge","enabledPermissions":{},"disabledPermissions":{"emailSend":True}}}}})
    check(ans[0]=="x:Account/set" and "locked" in ans[1].get("created",{}),"no-password account creation rejected")
    aid=ans[1]["created"]["locked"]["id"];cert=pathlib.Path(os.environ["FIXTURE_CERT"])
    ordinary_denied(cert)
    print("PASS no-password account rejects ordinary HTTP Basic and IMAP LOGIN with empty and synthetic nonempty passwords")
    kid,secret=create(admin,aid,os.environ["FIXTURE_SOURCE_IP"]+"/32",600,PERMS)
    token=session(raw("Bearer "+secret));check(token.aid==aid and set(token.session["accounts"])=={aid},"wrong account")
    boxes=token.call("Mailbox/get",{})["list"];inbox=next(b["id"] for b in boxes if b.get("role")=="inbox")
    i=Imap("mail.example.org",22143,timeout=20)
    try:
        check(i.starttls(ssl.create_default_context(cafile=str(cert)))[0]=="OK","TLS")
        check(i.authenticate("XOAUTH2",lambda _:("user="+USERNAME+"\x01auth=Bearer "+secret+"\x01\x01").encode())[0]=="OK","temporary key auth failed")
        raw_message=b"Subject: synthetic retained mail\r\n\r\nfixture"
        before=token.call("Email/get",{"ids":[],"properties":["id"]})["state"]
        rec=append(i,"INBOX",Literal(len(raw_message),raw_message),"(\\Seen)",'"14-Nov-2023 22:13:20 +0000"')
        changed=token.call("Email/changes",{"sinceState":before});check(len(changed["created"])==1,"created ambiguity")
        mid=changed["created"][0];digest(i,"INBOX",rec[0],rec[1],len(raw_message),rec[2],[b"\\Seen"])
        token.verify(mid,inbox,len(raw_message),rec[2],1700000000,json.dumps(["\\Seen"]))
        for name,args in (("x:Account/query",{}),("EmailSubmission/set",{"accountId":aid,"create":{"x":{"emailId":mid}}}),("Email/set",{"accountId":aid,"destroy":[mid]}),("Email/query",{"accountId":alice.aid})):
            out=method(token,name,args);check(out[0]=="error" or out[1].get("notCreated") or out[1].get("notDestroyed"),"privileged access accepted")
        print("PASS only source-scoped temporary key stores and reads exact synthetic message; denied admin, other account, send and delete")
    finally:i.logout()
    out=method(admin,"x:ApiKey/set",{"accountId":aid,"destroy":[kid]});check(kid in out[1].get("destroyed",[]),"revocation failed")
    for _ in range(30):
        if unauthorized(secret):break
        time.sleep(1)
    else:raise RuntimeError("revoked secret still accepted")
    out=method(admin,"x:Account/set",{"update":{aid:{"permissions":{"@type":"Merge","enabledPermissions":{},"disabledPermissions":{"authenticate":True,"emailSend":True}}}}})
    check(aid in out[1].get("updated",{}),"suspend failed")
    ordinary_denied(cert)
    # Even a new temporary API key must be denied while authenticate disabled.
    k2,s2=create(admin,aid,os.environ["FIXTURE_SOURCE_IP"]+"/32",600,PERMS);check(unauthorized(s2),"suspended account accepted new key")
    out=method(admin,"x:ApiKey/set",{"accountId":aid,"destroy":[k2]});check(k2 in out[1].get("destroyed",[]),"second revoke failed")
    print("PASS revoke -> explicit authentication suspension; ordinary auth still denied and new key cannot authenticate")
    # Authorized fixture-only reactivation proves stored email wasn't deleted.
    out=method(admin,"x:Account/set",{"update":{aid:{"permissions":{"@type":"Merge","enabledPermissions":{},"disabledPermissions":{"emailSend":True}}}}})
    check(aid in out[1].get("updated",{}),"fixture reactivate failed")
    k3,s3=create(admin,aid,os.environ["FIXTURE_SOURCE_IP"]+"/32",600,PERMS)
    t3=session(raw("Bearer "+s3));t3.verify(mid,inbox,len(raw_message),rec[2],1700000000,json.dumps(["\\Seen"]))
    out=method(admin,"x:ApiKey/set",{"accountId":aid,"destroy":[k3]});check(k3 in out[1].get("destroyed",[]),"last revoke failed")
    out=method(admin,"x:Account/set",{"update":{aid:{"permissions":{"@type":"Merge","enabledPermissions":{},"disabledPermissions":{"authenticate":True,"emailSend":True}}}}})
    check(aid in out[1].get("updated",{}),"final suspension failed")
    print("PASS synthetic data retained across suspension; no password created/reset")
if __name__=="__main__":main()
