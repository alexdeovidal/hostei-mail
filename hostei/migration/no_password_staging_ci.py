"""Synthetic-only no-primary-password staging account, exact hardened runtime.
No customer identities, addresses, data or credentials. Fixed isolated loopback only.
"""
import base64,hashlib,http.client,imaplib,json,os,pathlib,smtplib,ssl,time
from jmap_stream_ci import Jmap,check
from scoped_key_ci import raw,method,create,unauthorized,session
from imap_append_key_ci import Imap,Literal,append,digest,PERMS,HOST

USER="stage-nopass@example.org"
SEND_RECEIVE_OFF={"@type":"Merge","enabledPermissions":{},"disabledPermissions":{"emailSend":True,"emailReceive":True}}
FULL_OFF={"@type":"Merge","enabledPermissions":{},"disabledPermissions":{"emailSend":True,"emailReceive":True,"authenticate":True}}
BAD=("", "{CRYPT}", "{SHA512-CRYPT}", "synthetic-bad-password", "test-pass-123")

def basic_status(user,password):
    c=http.client.HTTPConnection("127.0.0.1",18080,timeout=10)
    try:
        h="Basic "+base64.b64encode((user+":"+password).encode()).decode()
        c.request("GET","/jmap/session",headers={"Authorization":h})
        r=c.getresponse();r.read()
        return r.status
    finally:c.close()

def imap_connection(cert):
    ctx=ssl.create_default_context(cafile=str(cert))
    check(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED,"TLS verify missing")
    i=Imap(HOST,22143,timeout=20)
    check(i.starttls(ctx)[0]=="OK","IMAP STARTTLS failed")
    return i

def imap_try(cert,pw=None,token=None,want=False):
    i=imap_connection(cert)
    try:
        try:
            if token is not None:
                i.authenticate("XOAUTH2",lambda _:("user="+USER+"\x01auth=Bearer "+token+"\x01\x01").encode())
            else:
                i.login(USER,pw)
        except imaplib.IMAP4.error:
            check(not want,"expected IMAP authentication denied")
        else:
            check(want,"unexpected IMAP authentication accepted")
        return i if want else None
    finally:
        if not want:
            try:i.logout()
            except Exception:pass

def smtp_try(cert,pw=None,token=None,control=False):
    # Fixed loopback socket; certificate must verify exact synthetic hostname.
    c=smtplib.SMTP("127.0.0.1",22025,timeout=20)
    try:
        c._host=HOST
        check(c.ehlo()[0]==250,"SMTP EHLO failed")
        ctx=ssl.create_default_context(cafile=str(cert))
        check(c.starttls(context=ctx)[0]==220,"SMTP STARTTLS failed")
        check(c.ehlo()[0]==250,"SMTP post TLS EHLO failed")
        if control:
            check(c.login("alice@example.org","test-pass-123")[0]==235,"SMTP positive control failed")
            check(c.mail("alice@example.org")[0]==250,"SMTP MAIL control failed")
            check(c.rcpt("bob@example.org")[0]==250,"SMTP recipient control failed")
            c.rset();check(c.mail("alice@example.org")[0]==250,"SMTP MAIL control failed")
            rc,_=c.rcpt(USER);c.rset()
            print("SMTP fixture envelope RCPT to staging status="+str(rc)+"; RSET/no DATA; delivery not tested",flush=True)
            check(rc in (250,251) or 500<=rc<600,"inconclusive SMTP recipient control")
            return
        mech="PLAIN" if token is None else "XOAUTH2"
        check(mech in c.esmtp_features.get("auth","").upper().split(),"SMTP mechanism not offered")
        if token is None:
            s=base64.b64encode(("\0"+USER+"\0"+pw).encode()).decode()
            code,_=c.docmd("AUTH","PLAIN "+s)
        else:
            s=base64.b64encode(("user="+USER+"\x01auth=Bearer "+token+"\x01\x01").encode()).decode()
            code,_=c.docmd("AUTH","XOAUTH2 "+s)
        if code==334:
            code,_=c.docmd("*")
        check(code in (534,535,538,550,554) or (pw=="" and code in (500,501)),"SMTP auth not definitively denied: "+str(code))
    finally:c.close()

def ordinary_denied(cert,values=BAD):
    for pw in values:
        check(basic_status(USER,pw) in (401,403),"ordinary JMAP authentication allowed")
        imap_try(cert,pw=pw)
        smtp_try(cert,pw=pw)

def deny_method(client,name,args,key=None):
    out=method(client,name,args)
    check(out[0]=="error" or bool(out[1].get("notCreated")) or bool(out[1].get("notDestroyed")),"unexpected privileged method")

def exact_key(admin,aid,kid,exists):
    out=method(admin,"x:ApiKey/get",{"accountId":aid,"ids":[kid],"properties":["id"]})
    check(out[0]=="x:ApiKey/get","key query failed")
    v=out[1]
    check(v.get("accountId")==aid and v.get("list")==([{"id":kid}] if exists else []) and v.get("notFound")==([] if exists else [kid]),"key readback mismatch")

def revoke(admin,aid,kid,secret,cert):
    exact_key(admin,aid,kid,True)
    out=method(admin,"x:ApiKey/set",{"accountId":aid,"destroy":[kid]})
    check(out[0]=="x:ApiKey/set" and out[1].get("destroyed")==[kid],"revoke failed")
    exact_key(admin,aid,kid,False)
    for _ in range(30):
        if unauthorized(secret):break
        time.sleep(1)
    else:raise RuntimeError("revoked bearer accepted")
    imap_try(cert,token=secret)
    smtp_try(cert,token=secret)

def account(admin,aid):
    out=method(admin,"x:Account/get",{"ids":[aid],"properties":["id","name","credentials","permissions"]})
    check(out[0]=="x:Account/get" and len(out[1].get("list",[]))==1 and not out[1].get("notFound"),"account query failed")
    a=out[1]["list"][0]
    check(a.get("id")==aid and a.get("name")=="stage-nopass","unexpected account")
    return a

def no_primary(account_obj):
    cred=account_obj.get("credentials")
    check(isinstance(cred,(dict,list)),"credentials property absent")
    values=cred.values() if isinstance(cred,dict) else cred
    check(not any(x.get("@type")=="Password" for x in values),"primary password exists")
    return len(cred)


def local_delivery_probe(cert,alice,bob,token,admin):
    # Workflow independently verifies container network is internal (no egress).
    # Strict synthetic recipient set, local sender/account. No forwarding/external addresses.
    check(os.getenv("FIXTURE_INTERNAL_DELIVERY")=="true","local delivery fixture flag required")
    check(not alice.call("Email/query",{})["ids"] and not bob.call("Email/query",{})["ids"] and not token.call("Email/query",{})["ids"],"fixture inbox not initially empty")
    def submit(recipient,label):
        check(recipient in ("bob@example.org",USER),"nonfixture recipient denied")
        c=smtplib.SMTP("127.0.0.1",22025,timeout=20)
        try:
            c._host=HOST;check(c.ehlo()[0]==250,"SMTP EHLO")
            check(c.starttls(context=ssl.create_default_context(cafile=str(cert)))[0]==220,"SMTP TLS")
            check(c.ehlo()[0]==250 and c.login("alice@example.org","test-pass-123")[0]==235,"SMTP control auth")
            check(c.mail("alice@example.org")[0]==250,"SMTP sender")
            code,_=c.rcpt(recipient)
            if 500<=code<600:return code
            check(code==250,"SMTP recipient inconclusive")
            data=("From: alice@example.org\r\nTo: "+recipient+"\r\nSubject: "+label+"\r\nMessage-ID: <"+label+"@example.org>\r\n\r\nSynthetic delivery probe only.\r\n").encode("ascii")
            code,_=c.data(data)
            return code
        finally:c.close()
    from email.parser import BytesParser
    from email.policy import default
    from jmap_stream_ci import guard_path
    def status_dsn():
        for mid in alice.call("Email/query",{})["ids"]:
            e=alice.get(mid)
            path=alice.session["downloadUrl"].replace("{accountId}",alice.aid).replace("{blobId}",e["blobId"]).replace("{name}","fixture.eml").replace("{type}","message%2Frfc822")
            b=alice.request("GET",guard_path(path))
            check(len(b)<=256*1024,"DSN fixture length")
            message=BytesParser(policy=default).parsebytes(b)
            for p in message.walk():
                if p.get_content_type()=="message/delivery-status":
                    blocks=p.get_payload()
                    if isinstance(blocks,list):
                        for block in blocks:
                            recipient=str(block.get("Final-Recipient","")).lower()
                            if recipient.split(";")[-1].strip()==USER and str(block.get("Action","")).lower()=="failed" and str(block.get("Status","")).startswith("5."):
                                reason=str(block.get("Diagnostic-Code","")).lower()
                                check("not authorized to receive email" in reason or "not authorised to receive email" in reason,"permanent DSN authorization cause not proven")
                                return True
        return False
    check(submit("bob@example.org","staging-positive-control")==250,"normal local delivery not accepted")
    code=submit(USER,"staging-negative-control")
    check(code==250 or 500<=code<600,"disabled receive SMTP outcome inconclusive")
    for _ in range(60):
        check(not token.call("Email/query",{})["ids"],"disabled receive delivered a message")
        ids=bob.call("Email/query",{})["ids"]
        q=method(admin,"x:QueuedMessage/query",{})
        check(q[0]=="x:QueuedMessage/query" and isinstance(q[1].get("ids"),list),"queue proof unavailable")
        if len(ids)==1 and q[1]["ids"]==[] and (500<=code<600 or status_dsn()):
            meta=bob.call("Email/get",{"ids":ids,"properties":["subject"]})["list"]
            check(len(meta)==1 and meta[0]["subject"]=="staging-positive-control","wrong positive control")
            print("PASS exact local SMTP delivery control=1, disabled mailbox=0, queue empty; rejection="+str(code)+" permanent DSN="+str(code==250),flush=True)
            return
        time.sleep(1)
    raise RuntimeError("local delivery/queue/DSN proof not complete")

def main():
    check(os.getenv("GITHUB_ACTIONS")=="true","fixture only")
    cert=pathlib.Path(os.environ["FIXTURE_CERT"])
    check(cert.is_file(),"fixture certificate missing")
    alice=Jmap("alice@example.org");bob=Jmap("bob@example.org")
    admin=raw("Basic "+base64.b64encode(b"admin:bootstrap-secret").decode());admin.api=alice.api
    ip=os.environ["FIXTURE_SOURCE_IP"]+"/32"
    # Explicit empty credentials: never convert a wrapper-only verifier into a literal password.
    out=method(admin,"x:Account/set",{"create":{"stage":{"@type":"User","name":"stage-nopass","domainId":os.environ["FIXTURE_DOMAIN_ID"],"credentials":{},"permissions":SEND_RECEIVE_OFF}}})
    check(out[0]=="x:Account/set" and "stage" in out[1].get("created",{}),"no-password account creation rejected")
    aid=out[1]["created"]["stage"]["id"]
    check(aid not in (alice.aid,bob.aid),"account isolation")
    a=account(admin,aid)
    check(no_primary(a)==0,"staged account not credential-free")
    check(a.get("permissions")==SEND_RECEIVE_OFF,"staging permissions readback mismatch")
    smtp_try(cert,control=True)
    ordinary_denied(cert)
    print("PASS synthetic account created without primary or secondary credentials; normal JMAP/IMAP/SMTP auth denied")
    # As documented, authenticate remains enabled only while scoped migration key exists.
    kid,secret=create(admin,aid,ip,600,PERMS)
    token=session(raw("Bearer "+secret))
    check(token.aid==aid and set(token.session["accounts"])=={aid},"key account boundary")
    check(no_primary(account(admin,aid))==1,"unexpected credential count")
    if os.getenv("FIXTURE_INTERNAL_DELIVERY")=="true":local_delivery_probe(cert,alice,bob,token,admin)
    ordinary_denied(cert,("{CRYPT}","test-pass-123"))
    smtp_try(cert,token=secret)
    i=imap_try(cert,token=secret,want=True)
    try:
        data=b"Subject: synthetic no-password migration\\r\\n\\r\\nbody"
        # Construct exact wire bytes with CRLF independent of source file encoding.
        data=data.replace(b"\\r",b"\r").replace(b"\\n",b"\n")
        literal=Literal(len(data),data)
        valid,uid,sha=append(i,"INBOX",literal,"(\\Seen customer)",'"14-Nov-2023 22:13:20 +0000"')
        check(sha==hashlib.sha256(data).hexdigest(),"append digest mismatch")
        digest(i,"INBOX",valid,uid,len(data),sha,[b"\\Seen",b"customer"])
        rows=token.call("Email/query",{})["ids"]
        check(len(rows)==1,"message count mismatch")
        mid=rows[0]
        deny_method(token,"Email/query",{"accountId":bob.aid})
        deny_method(token,"x:Account/query",{})
        deny_method(token,"EmailSubmission/set",{"accountId":aid,"create":{"x":{"emailId":mid}}})
        deny_method(token,"Email/set",{"accountId":aid,"destroy":[mid]})
        check(token.call("Email/query",{})["ids"]==rows,"message not preserved")
    finally:
        i.logout()
    revoke(admin,aid,kid,secret,cert)
    check(no_primary(account(admin,aid))==0,"revoked key remains")
    ordinary_denied(cert,("test-pass-123",))
    print("PASS isolated IMAP-only staging key exact MIME/date/flags; normal auth and SMTP bearer denied; revoked and independent notFound")
    # Prove full suspension: second scoped key exists but cannot authenticate once
    # every account auth permission is disabled; then revoke it without re-enabling.
    kid2,secret2=create(admin,aid,ip,600,PERMS)
    token2=session(raw("Bearer "+secret2))
    check(token2.call("Email/query",{})["ids"]==rows,"staged data lost after revoke")
    x=method(admin,"x:Account/set",{"update":{aid:{"permissions":FULL_OFF}}})
    check(x[0]=="x:Account/set" and aid in x[1].get("updated",{}),"full suspension failed")
    # Cache changes can be asynchronous. Never claim suspension until readback denied.
    for _ in range(30):
        if unauthorized(secret2):break
        time.sleep(1)
    else:raise RuntimeError("fully suspended account accepts existing key")
    imap_try(cert,token=secret2)
    smtp_try(cert,token=secret2)
    revoke(admin,aid,kid2,secret2,cert)
    a=account(admin,aid)
    check(no_primary(a)==0 and a.get("permissions",{}).get("disabledPermissions",{}).get("authenticate") is True,"final suspension readback")
    ordinary_denied(cert,("test-pass-123",))
    check(Jmap("alice@example.org").aid==alice.aid and Jmap("bob@example.org").aid==bob.aid,"other account changed")
    print("PASS full suspension blocks secondary bearer; final no credentials, authentication disabled, other accounts unchanged")
if __name__=="__main__":main()
