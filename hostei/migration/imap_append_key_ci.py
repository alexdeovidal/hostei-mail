"""Exact hardened synthetic IMAP APPEND with a per-account expiring API key.
No production endpoints or credentials. Pin the isolated fixture's own TLS cert.
"""
import datetime,hashlib,imaplib,json,os,pathlib,re,socket,ssl,subprocess,tempfile
from jmap_stream_ci import Jmap,check
from scoped_key_ci import raw,method,create,unauthorized,session
PERMS=("authenticate","imapAuthenticate","imapCapability","imapAppend","imapExamine","imapFetch","imapList","imapStatus","jmapMailboxGet","jmapEmailGet","jmapEmailQuery","jmapEmailChanges","jmapBlobGet")
HOST="mail.example.org"
class Literal:
    def __init__(self,size,data=None):
        self.size=size;self.remaining=size;self.header=b"Subject: synthetic migration fixture\r\nContent-Type: text/plain\r\n\r\n";self.data=data;self.sha=hashlib.sha256()
    def __len__(self):return self.size
    def chunks(self):
        while self.remaining:
            n=min(1024*1024,self.remaining)
            if self.data is not None:b=self.data[self.size-self.remaining:self.size-self.remaining+n]
            else:
                h=self.header[:n];self.header=self.header[len(h):];k=n-len(h);b=h+(b"x"*76+b"\r\n")*(k//78)+b"x"*(k%78)
            check(len(b)==n,"literal length");self.remaining-=n;self.sha.update(b);yield b
class Imap(imaplib.IMAP4):
    def _create_socket(self,timeout):return socket.create_connection(("127.0.0.1",22143),timeout)
    def send(self,data):
        if isinstance(data,Literal):
            for chunk in data.chunks():super().send(chunk)
        else:super().send(data)
def tls_cert():
    result=subprocess.run(["openssl","s_client","-starttls","imap","-connect","127.0.0.1:22143","-servername",HOST,"-showcerts"],input=b"",stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    cert=re.search(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",result.stdout,re.S)
    check(cert is not None,"fixture TLS certificate absent")
    return cert.group()+b"\n"
def connect(cert,secret):
    ctx=ssl.create_default_context(cafile=str(cert));check(ctx.check_hostname and ctx.verify_mode==ssl.CERT_REQUIRED,"TLS verification disabled")
    i=Imap(HOST,22143,timeout=100);check(i.starttls(ctx)[0]=="OK","STARTTLS failed")
    check("AUTH=XOAUTH2" in i.capabilities,"XOAUTH2 missing")
    check(i.authenticate("XOAUTH2",lambda _:("user=alice@example.org\x01auth=Bearer "+secret+"\x01\x01").encode())[0]=="OK","API key auth failed")
    return i
def append(i,mailbox,literal,flags,date):
    # Do not use IMAP4.append: it normalizes bare LF, altering the original MIME.
    i.literal=literal;typ,resp=i._simple_command("APPEND",i._quote(mailbox),flags,date)
    check(typ=="OK","APPEND rejected "+str(resp))
    val=i.response("APPENDUID")[1];check(len(val)==1 and val[0] is not None,"APPENDUID missing")
    m=re.fullmatch(rb"(\d+) (\d+)",val[0]);check(m is not None,"APPENDUID shape")
    check(literal.remaining==0,"literal incomplete");return m.group(1),m.group(2),literal.sha.hexdigest()
def digest(i,mailbox,validity,uid,expected_size,sha,flags):
    check(i.select(i._quote(mailbox),readonly=True)[0]=="OK","EXAMINE failed")
    check(i.response("UIDVALIDITY")[1]==[validity],"UIDVALIDITY mismatch")
    t,meta=i.uid("FETCH",uid,"(UID RFC822.SIZE FLAGS INTERNALDATE)");check(t=="OK" and len(meta)==1,"metadata fetch")
    rawmeta=meta[0];check(isinstance(rawmeta,bytes),"metadata not bytes")
    check(re.search(rb"RFC822.SIZE "+str(expected_size).encode()+rb"\b",rawmeta),"message size mismatch")
    got={x.lower() for x in imaplib.ParseFlags(rawmeta)};expected={x.lower() for x in flags}
    if got-{b"\\recent",b"$hasattachment",b"$hasnoattachment"}!=expected:print("SYNTHETIC_FLAGS",sorted(got),sorted(expected),flush=True)
    check(got-{b"\\recent",b"$hasattachment",b"$hasnoattachment"}==expected,"flags mismatch")
    match=re.search(rb'INTERNALDATE "([^"]+)"',rawmeta);check(match is not None,"internal date missing")
    dt=datetime.datetime.strptime(match.group(1).decode(),"%d-%b-%Y %H:%M:%S %z")
    check(int(dt.timestamp())==1700000000,"internal date mismatch")
    h=hashlib.sha256();n=0
    while n<expected_size:
        lim=min(1024*1024,expected_size-n);t,data=i.uid("FETCH",uid,"(BODY.PEEK[]<%d.%d>)"%(n,lim))
        check(t=="OK","partial fetch failed");parts=[x[1] for x in data if isinstance(x,tuple)]
        check(len(parts)==1 and len(parts[0])==lim,"partial fetch mismatch")
        h.update(parts[0]);n+=len(parts[0])
    check(n==expected_size and h.hexdigest()==sha,"wire mismatch")
    return True
def main():
    check(os.getenv("GITHUB_ACTIONS")=="true","CI fixture only")
    alice=Jmap("alice@example.org");bob=Jmap("bob@example.org")
    admin=raw("Basic YWRtaW46Ym9vdHN0cmFwLXNlY3JldA==");admin.api=alice.api
    folder=alice.mailbox("IMAP migration fixture")
    ip=os.environ["FIXTURE_SOURCE_IP"]+"/32";kid,secret=create(admin,alice.aid,ip,600,PERMS)
    token=session(raw("Bearer "+secret));check(token.aid==alice.aid and set(token.session["accounts"])=={alice.aid},"wrong account")
    with tempfile.TemporaryDirectory() as tmp:
        cert=pathlib.Path(os.environ["FIXTURE_CERT"]);check(cert.is_file(),"fixture pin absent")
        # Certificate originates from isolated ephemeral fixture. Hostname verification stays on.
        i=connect(cert,secret)
        try:
            f="IMAP migration fixture";date='"14-Nov-2023 22:13:20 +0000"';flags="(\\Seen customer)"
            data=b"Subject: exact LF fixture\n\nbody\n"
            def append_and_map(literal,flags):
                before=token.call("Email/get",{"ids":[],"properties":["id"]})["state"]
                receipt=append(i,f,literal,flags,date)
                change=token.call("Email/changes",{"sinceState":before,"maxChanges":10})
                check(len(change["created"])==1 and not change["destroyed"] and not change["hasMoreChanges"],"ambiguous created IDs; stop")
                return receipt,change["created"][0]
            one,mid1=append_and_map(Literal(len(data),data),flags);two,mid2=append_and_map(Literal(len(data),data),flags)
            check(one[1]!=two[1],"duplicate MIME collapsed")
            for u,v,h in (one,two):digest(i,f,u,v,len(data),h,[b"\\Seen",b"customer"])
            mids=[mid1,mid2];check(mid1!=mid2,"JMAP multiplicity")
            # Verify bounded state-based mapping; IMAP OBJECTID not supported in this runtime.
            result=token.call("Email/get",{"ids":mids,"properties":["id","mailboxIds","keywords","receivedAt","size"]})
            check(len(result["list"])==2 and not result.get("notFound"),"JMAP changes mapping failed")
            check(all(e["mailboxIds"]=={folder:True} and e["keywords"].get("$seen") and e["keywords"].get("customer") and e["receivedAt"]=="2023-11-14T22:13:20Z" for e in result["list"]),"JMAP metadata")
            for mid,receipt in ((mid1,one),(mid2,two)):token.verify(mid,folder,len(data),receipt[2],1700000000,json.dumps(["\\Seen","customer"]))
            print("PASS scoped IMAP TLS bearer, exact LF MIME/flags/date/duplicates and state-based JMAP IDs")
            # Preserve an already-marked-deleted source message as data, without
            # sending STORE/EXPUNGE or actually removing it.
            gone=b"Subject: deleted-flag fixture\\r\\n\\r\\nkeep body"
            rec,deleted_id=append_and_map(Literal(len(gone),gone),"(\\\\Deleted)")
            digest(i,f,rec[0],rec[1],len(gone),rec[2],[b"\\\\Deleted"])
            meta=token.get(deleted_id);print("SYNTHETIC_DELETED_KEYWORDS",sorted(meta["keywords"]))
            check(meta["keywords"].get("$deleted") is True,"deleted flag is not represented as JMAP keyword")
            print("PASS non-expunged deleted flag and original body retained")
            # Cumulative bytes exceed JMAP temporary upload quota. The regular
            # IMAP request cap remains 50 MiB: use bounded individual literals.
            total=0
            for n in (20*1024*1024,20*1024*1024,20*1024*1024,49*1024*1024):
                big,mid=append_and_map(Literal(n),"(\\Seen)")
                digest(i,f,big[0],big[1],n,big[2],[b"\\Seen"])
                token.verify(mid,folder,n,big[2],1700000000,json.dumps(["\\Seen"]))
                total+=n
            check(total>50_000_000,"cumulative fixture too small")
            print("PASS cumulative 109 MiB in bounded IMAP literals with normal quota and exact readback")
            # Oversize is a separate explicit gate. Never attempt over-limit source files.
            other=method(token,"Email/query",{"accountId":bob.aid});check(other[0]=="error","cross-account allowed")
            for name,args in (("x:Account/query",{}),("EmailSubmission/set",{"accountId":alice.aid,"create":{"x":{"emailId":mids[0]}}}),("Email/set",{"accountId":alice.aid,"destroy":[mids[0]]})):
                q=method(token,name,args);check(q[0]=="error" or bool(q[1].get("notCreated")) or bool(q[1].get("notDestroyed")),"privileged method allowed")
            print("PASS narrow token denied cross-account, admin/send/delete")
        finally:
            try:i.logout()
            except Exception:pass
    out=method(admin,"x:ApiKey/set",{"accountId":alice.aid,"destroy":[kid]});check(kid in out[1].get("destroyed",[]),"revoke failed")
    import time
    for _ in range(30):
        if unauthorized(secret):break
        time.sleep(1)
    else:raise RuntimeError("revoked credential accepted")
    check(Jmap("alice@example.org").aid==alice.aid,"original credential changed")
    print("PASS revocation")
if __name__=="__main__":main()
