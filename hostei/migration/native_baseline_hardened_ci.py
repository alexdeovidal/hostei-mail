"""Exact hardened engine + internal-network synthetic SMTP/JMAP/IMAP proof.
CI only, fixed example.org addresses, no customer data or external destination.
"""
import base64,hashlib,json,os,pathlib,smtplib,ssl,sqlite3,time
from jmap_stream_ci import Jmap,check
from scoped_key_ci import raw,method,create,session,unauthorized
from imap_append_key_ci import connect,append,digest as imap_digest,Literal,PERMS,HOST
from native_baseline_lab import FrozenNativeBaseline,snapshot,canonical,digest,receipt_rows
from target_uid_readback_lab import attest,prior_pin
from indexed_jmap_runner import schema as source_schema,stamp
from receipt_v2 import schema as uid_schema,key as v2_key
from envelope_receiver import schema as gateway_schema
from scoped_https_gateway import validate_jmap
from source_stream_contract import Denied
import native_baseline_lab as baseline

def smtp_send(cert,n):
    c=smtplib.SMTP("127.0.0.1",22025,timeout=20)
    try:
        c._host=HOST;check(c.ehlo()[0]==250,"SMTP EHLO")
        check(c.starttls(context=ssl.create_default_context(cafile=str(cert)))[0]==220,"SMTP TLS")
        check(c.ehlo()[0]==250 and c.login("bob@example.org","test-pass-123")[0]==235,"SMTP auth")
        check(c.mail("bob@example.org")[0]==250 and c.rcpt("alice@example.org")[0]==250,"local recipient")
        data=("From: bob@example.org\r\nTo: alice@example.org\r\nSubject: synthetic native %d\r\nMessage-ID: <native-%d@example.org>\r\n\r\nSynthetic fixture\r\n"%(n,n)).encode("ascii")
        check(c.data(data)[0]==250,"local SMTP delivery not accepted")
    finally:c.close()

def main():
    check(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("FIXTURE_INTERNAL_DELIVERY")=="true","isolated fixture only")
    cert=pathlib.Path(os.environ["FIXTURE_CERT"]);check(cert.is_file(),"fixture cert")
    alice=Jmap("alice@example.org")
    admin=raw("Basic "+base64.b64encode(b"admin:bootstrap-secret").decode());admin.api=alice.api
    check(not alice.call("Email/query",{})["ids"],"nonempty initial fixture")
    for n in range(3):smtp_send(cert,n)
    for _ in range(60):
        if len(alice.call("Email/query",{})["ids"])==3:break
        time.sleep(1)
    else:raise RuntimeError("synthetic native SMTP delivery absent")
    mb=[x["id"] for x in alice.call("Mailbox/get",{})["list"] if x.get("role")=="inbox"]
    check(len(mb)==1,"fixture Inbox identity")
    inbox=mb[0];aid=alice.aid
    kid,secret=create(admin,aid,os.environ["FIXTURE_SOURCE_IP"]+"/32",600,PERMS)
    token=session(raw("Bearer "+secret));check(token.aid==aid,"fixture target account")
    calls=[]
    original=token.call
    def limited(name,args):
        req={"using":["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],"methodCalls":[[name,{"accountId":aid,**args},"c"]]}
        validate_jmap(json.dumps(req).encode(),{aid})
        calls.append(name);return original(name,args)
    token.call=limited
    source=sqlite3.connect(":memory:");source_schema(source);uid_schema(source)
    target=sqlite3.connect(":memory:");gateway_schema(target);target.execute("PRAGMA query_only=ON")
    # Force small actual query pages (production gate cap remains 128).
    baseline.PAGE=2
    health=lambda:True;deadline=time.monotonic()+240;guard=lambda:None
    def verify_one(row):
        im=connect(cert,secret)
        try:
            kw=[b"\\Seen",b"customer"]
            return imap_digest(im,"INBOX",row["uidvalidity"].encode(),row["uid"].encode(),row["size"],row["sha256"],kw)
        finally:im.logout()
    def proof(rows):return attest(target,aid,rows,[],prior_pin(aid,[]),verify_one,health,deadline)
    try:
        pre=snapshot(token,guard);native={"schema":1,"targetAccount":aid,"folders":[{"mailboxId":x["mailboxId"],"ids":x["ids"]} for x in pre["folders"]],"evidenceSha256":"1"*64}
        check(sum(len(x["ids"]) for x in native["folders"])==3,"native identity count")
        boxes={"alice/inbox":inbox}
        g=FrozenNativeBaseline(token,source,"alice",boxes,native,digest(native),proof,health,deadline)
        # Actual scoped TLS IMAP APPEND and exact UID readback before constructing
        # synthetic source/gateway journal records. No production receipt.
        wire=b"Subject: synthetic imported message\r\n\r\nbody"
        im=connect(cert,secret)
        try:
            uv,uid,sha=append(im,"INBOX",Literal(len(wire),wire),"(\\Seen customer)",'"14-Nov-2023 22:13:20 +0000"')
            check(imap_digest(im,"INBOX",uv,uid,len(wire),sha,[b"\\Seen",b"customer"]),"actual imported wire")
        finally:im.logout()
        uv,uid=uv.decode(),uid.decode();rid=v2_key(aid,inbox,uv,uid);ns=1700000000000000000;kw={"$seen":True,"customer":True}
        source.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?,?,?,?)",("alice","alice/inbox","synthetic-file",rid,len(wire),ns,sha,json.dumps(kw),"verified"))
        source.execute("INSERT INTO uid_receipts_v2 VALUES(?,?,?,?,?,?,?,?)",("alice","alice/inbox","synthetic-file",aid,inbox,uv,uid,rid));source.commit()
        target.execute("PRAGMA query_only=OFF")
        ref="2"*64;meta={"ref":ref,"sha256":sha,"size":len(wire),"mailboxId":inbox,"keywords":kw,"receivedAt":stamp(ns)}
        target.execute("INSERT INTO envelope VALUES(?,?,?,?,?)",(aid,ref,canonical(meta).decode(),rid,"verified"))
        target.execute("INSERT INTO imap_receipt VALUES(?,?,?,?,?)",(aid,ref,"before",uv,uid));target.commit();target.execute("PRAGMA query_only=ON")
        check(g.check(token,source,"alice",boxes,proof)=={"verified":1,"native":3},"actual mixed identity guard")
        print("PASS exact hardened engine: native SMTP3, migrated IMAP UID1, gateway-only query/get mailbox pagination, independent exact UID readback",flush=True)
        smtp_send(cert,4)
        for _ in range(60):
            if len(alice.call("Email/query",{})["ids"])==5:break
            time.sleep(1)
        else:raise RuntimeError("concurrent native SMTP fixture absent")
        try:g.check(token,source,"alice",boxes,proof)
        except Denied:check(g.stopped,"sticky stop")
        else:raise RuntimeError("concurrent native accepted")
        check(set(calls)=={"Email/query","Mailbox/get"},"scope widened")
        print("PASS actual concurrent inbound identity triggers HOLD without rebase or second APPEND",flush=True)
    finally:
        source.close();target.close()
        out=method(admin,"x:ApiKey/set",{"accountId":aid,"destroy":[kid]});check(kid in out[1].get("destroyed",[]),"key revoke")
        for _ in range(30):
            if unauthorized(secret):break
            time.sleep(1)
        else:raise RuntimeError("key remains active")
if __name__=="__main__":main()
