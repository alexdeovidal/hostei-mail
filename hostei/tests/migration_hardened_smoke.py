"""Synthetic mail migration test ONLY. Never accepts a source or target URL.
Tests an independent IMAP reference flow, not Vandelay or customer migration."""
import collections
import datetime
import email
from email import policy
from email.message import EmailMessage
import hashlib
import imaplib
import json
import os
import re
import smtplib
import subprocess
import time
from s3_smoke import assert_runner, repeat_until

SOURCE_PORT, DEST_PORT, DEST_SMTP = 21143, 22143, 22025
USER="migrate@example.org"
PW="synthetic-Migration-Auth-2026!"
HOST="127.0.0.1"
FOLDERS=("INBOX","Arquivo","Arquivo/2025")
DATE='"02-Jan-2025 03:04:05 +0000"'
DATE2='"03-Feb-2025 11:22:33 +0000"'
DATE_RX=re.compile(rb'INTERNALDATE "([^"]+)"',re.I)

def call(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=120, **kwargs)

def connect(port):
    m=imaplib.IMAP4(HOST,port,timeout=20)
    try:
        m.login(USER,PW)
    except BaseException:
        m.shutdown()
        raise
    return m

def canonical_flags(meta,raw):
    flags=imaplib.ParseFlags(meta)
    # Stalwart auto-computes these two IMAP keywords from MIME, while
    # Dovecot does not expose them. Verify their meaning instead of
    # mistaking them for a changed user flag. All other flags are exact.
    computed={f.lower() for f in flags if f.lower() in (b"$hasattachment",b"$hasnoattachment")}
    if computed:
        has_attachment=any(email.message_from_bytes(raw,policy=policy.default).iter_attachments())
        assert computed==({b"$hasattachment"} if has_attachment else {b"$hasnoattachment"})
    ignore={b"\\recent",b"$hasattachment",b"$hasnoattachment"}
    return tuple(sorted(f.decode("ascii") for f in flags if f.lower() not in ignore))

def read_folder(client,name):
    typ,_=client.select(name,readonly=True)
    assert typ=="OK",name
    typ,ids=client.uid("search",None,"ALL")
    assert typ=="OK"
    rows=[]
    for uid in ids[0].split():
        typ,items=client.uid("fetch",uid,"(FLAGS INTERNALDATE BODY.PEEK[])")
        assert typ=="OK"
        item=next(x for x in items if isinstance(x,tuple))
        meta,raw=item
        # Servers may put FLAGS and INTERNALDATE before or after the literal.
        suffix=b" ".join(x for x in items if isinstance(x,bytes))
        meta+=b" "+suffix
        stamp=DATE_RX.search(meta)
        assert stamp,meta
        dt=datetime.datetime.strptime(stamp.group(1).decode("ascii"),"%d-%b-%Y %H:%M:%S %z")
        raw_hash=hashlib.sha256(raw).hexdigest()
        rows.append({"uid":uid,"key":(raw_hash,int(dt.timestamp())),"raw":raw,
            "date":'"'+stamp.group(1).decode("ascii")+'"',"flags":canonical_flags(meta,raw)})
    return rows

def summary(rows):
    return collections.Counter((r["key"],r["flags"]) for r in rows)

def msg(label,attachment=b""):
    m=EmailMessage()
    m["From"]="alice@example.org"
    m["To"]=USER
    m["Subject"]=label
    m["Message-ID"]=f"<{label}@example.org>"
    m.set_content("Synthetic "+label)
    if attachment:
        m.add_attachment(attachment,maintype="application",subtype="octet-stream",filename="test.bin")
    return m.as_bytes(policy=policy.SMTP)

def append(client,folder,raw,date,flags=()):
    flaglist="("+ " ".join(flags)+")" if flags else None
    assert client.append(folder,flaglist,date,raw)[0]=="OK"

def new_folders(client):
    for folder in FOLDERS[1:]:
        assert client.create(folder)[0]=="OK"

def fixture():
    attachment=os.urandom(8*1024*1024)
    with connect(SOURCE_PORT) as src:
        new_folders(src)
        raw=msg("duplicate-preservation",attachment)
        append(src,"INBOX",raw,DATE,("\\Seen",))
        append(src,"INBOX",raw,DATE,("\\Seen",))
        append(src,"INBOX",msg("answer-marker"),DATE2,("\\Answered",))
        append(src,"INBOX",msg("deleted-marker"),DATE,("\\Deleted",))
        append(src,"Arquivo",msg("flagged-marker"),DATE,("\\Flagged","hosteikeyword"))
        append(src,"Arquivo/2025",msg("nested-marker"),DATE2)
    return hashlib.sha256(attachment).hexdigest()

def delta(src,dst,folder,allow_flag_updates=True):
    # Reference algorithm for fixture, never used in production. Match multiset
    # by (wire SHA-256 and internal date), not Message-ID alone. No expunge.
    a=read_folder(src,folder)
    b=read_folder(dst,folder)
    deleted=[r for r in a if "\\Deleted" in r["flags"]]
    a=[r for r in a if "\\Deleted" not in r["flags"]]
    grouped=collections.defaultdict(list)
    for r in b:
        grouped[r["key"]].append(r)
    added=changed=0
    for row in a:
        choices=grouped[row["key"]]
        match=next((r for r in choices if r["flags"]==row["flags"]),None)
        if match:
            choices.remove(match)
            continue
        if choices:
            match=choices.pop(0)
            if allow_flag_updates:
                assert dst.select(folder,readonly=False)[0]=="OK"
                assert dst.uid("store",match["uid"],"FLAGS.SILENT","("+" ".join(row["flags"])+")")[0]=="OK"
                changed+=1
            continue
        append(dst,folder,row["raw"],row["date"],row["flags"])
        added+=1
    extras=sum(map(len,grouped.values()))
    return added,changed,len(deleted),extras

def compare(src,dst):
    for folder in FOLDERS:
        expected=[r for r in read_folder(src,folder) if "\\Deleted" not in r["flags"]]
        actual=read_folder(dst,folder)
        if summary(expected)!=summary(actual):
            print("Synthetic reconciliation mismatch:",folder,"counts",len(expected),len(actual),flush=True)
            for label,rows in (("source",expected),("dest",actual)):
                for row in rows:
                    raw=row["raw"]
                    subject=email.message_from_bytes(raw,policy=policy.default)["Subject"]
                    # Synthetic diagnostics only. Keep exact wire checksum as acceptance gate.
                    canonical=hashlib.sha256(raw.replace(b"\r\n",b"\n").rstrip(b"\n")).hexdigest()[:16]
                    print(label,subject,"wire",row["key"][0][:16],"normalized",canonical,"bytes",len(raw),"date",row["key"][1],"flags",row["flags"],flush=True)
            raise AssertionError("Exact synthetic reconciliation mismatch: "+folder)

def provision_destination(hash_value):
    # Local CLI communicates over fixture loopback; distroless has no shell.
    # Only synthetic fixture hash; never retrieve any real source credential.
    from pathlib import Path
    cli=["integration/stalwart/stalwart-cli"]
    env=dict(os.environ,STALWART_URL="http://127.0.0.1:18080",
        STALWART_USER="admin",STALWART_PASSWORD="bootstrap-secret")
    q=call(*(cli+["query","Domain","--json"]),env=env,capture_output=True,text=True).stdout
    domains=[json.loads(line) for line in q.splitlines() if line.strip()]
    assert len(domains)==1, "Expected isolated synthetic domain"
    domain_id=domains[0]["id"]
    plan={"@type":"create","object":"Account","value":{"migrate":{"@type":"User","name":"migrate",
        "domainId":domain_id,"credentials":{"0":{"@type":"Password","secret":hash_value}},
        "aliases":{"0":{"name":"support","domainId":domain_id,"enable":True}}}}}
    path=Path(os.environ["RUNNER_TEMP"])/"hostei-hardened-migrate-plan.ndjson"
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,"w") as file:
            file.write(json.dumps(plan)+"\n")
        call(*(cli+["apply","--file",str(path),"--quiet"]),env=env)
    finally:
        path.unlink(missing_ok=True)

def is_ready():
    cmd=["curl","-fsS","-u","alice@example.org:test-pass-123",
         "http://127.0.0.1:18080/jmap/session"]
    return subprocess.run(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0

def main():
    assert_runner()
    # Only synthetic fixture hash from local CI file; no source credential lookup.
    from pathlib import Path
    user_line=Path(os.environ["RUNNER_TEMP"]+"/hostei-dovecot-users").read_text().strip()
    hash_value=user_line.partition(":")[2]
    assert user_line.startswith(USER+":{SHA512-CRYPT}$6$")
    repeat_until(is_ready,seconds=180)
    # Distinguish network/bootstrap from migration-specific authentication.
    with imaplib.IMAP4(HOST,DEST_PORT,timeout=20) as control:
        control.login("alice@example.org","test-pass-123")
    print("Control: destination IMAP listener and existing fixture login OK",flush=True)
    repeat_until(lambda: login_ready(SOURCE_PORT),seconds=30)
    print("Control: Dovecot persisted SHA512-CRYPT fixture login OK",flush=True)
    # Dovecot stores {SHA512-CRYPT}$6$..., while Stalwart documents raw $6$
    # (or {CRYPT}$6$...), not the Dovecot-specific scheme wrapper. Strip
    # ONLY that exact marker, preserving salt and digest verbatim.
    target_hash=hash_value.removeprefix("{SHA512-CRYPT}")
    assert re.fullmatch(r"\$6\$(?:rounds=[0-9]+\$)?[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}",target_hash), "Synthetic hash is not canonical SHA512 crypt"
    provision_destination(target_hash)
    # Refresh synthetic server caches and ensure final bootstrap finished.
    call("docker","restart","hostei-migration-dest")
    repeat_until(is_ready,seconds=180)
    try:
        assert login_ready(DEST_PORT)
    except (OSError,imaplib.IMAP4.error) as exc:
        raise RuntimeError("Synthetic imported $6$ credential login rejected: "+str(exc)) from exc
    print("Control: normalized hash login OK on Stalwart",flush=True)
    expected_attachment=fixture()
    # Prove actual source stores objects in Maildir, generated by Dovecot.
    call("docker","exec","hostei-migration-source","sh","-c","test $(find /mail -type f -path '*/cur/*' | wc -l) -gt 0")
    with connect(SOURCE_PORT) as src, connect(DEST_PORT) as dst:
        new_folders(dst)
        results=[delta(src,dst,f) for f in FOLDERS]
        assert sum(r[0] for r in results)==5
        assert sum(r[2] for r in results)==1
        compare(src,dst)
        assert all(delta(src,dst,f)[0:2]==(0,0) for f in FOLDERS)
        # Source update during transition and extra synthetic inbound mail.
        assert src.select("Arquivo",readonly=False)[0]=="OK"
        row=read_folder(src,"Arquivo")[0]
        assert src.select("Arquivo",readonly=False)[0]=="OK"
        assert src.uid("store",row["uid"],"+FLAGS.SILENT","(\\Seen secondkeyword)")[0]=="OK"
        append(src,"INBOX",msg("after-checkpoint"),DATE2)
        results=[delta(src,dst,f) for f in FOLDERS]
        assert sum(r[0] for r in results)==1 and sum(r[1] for r in results)==1
        compare(src,dst)
        assert {"hosteikeyword","secondkeyword","\\Seen","\\Flagged"}<=set(read_folder(dst,"Arquivo")[0]["flags"]), "Client keywords or flags lost"
        assert all(delta(src,dst,f)[0:2]==(0,0) for f in FOLDERS)
        copied=read_folder(dst,"INBOX")
        parts=[p for r in copied for p in email.message_from_bytes(r["raw"],policy=policy.default).iter_attachments()]
        assert len(parts)==2 and all(hashlib.sha256(p.get_payload(decode=True)).hexdigest()==expected_attachment for p in parts)
    # Check alias receives authorized local SMTP only. No external addresses.
    with smtplib.SMTP(HOST,DEST_SMTP,timeout=20) as s:
        s.login("alice@example.org","test-pass-123")
        assert not s.sendmail("alice@example.org",["support@example.org"],msg("alias-test"))
    def delivered():
        with connect(DEST_PORT) as m:
            assert m.select("INBOX",readonly=True)[0]=="OK"
            typ,ids=m.uid("search",None,"HEADER","Subject","alias-test")
            assert typ=="OK"
            return len(ids[0].split())==1
    repeat_until(delivered)
    print("PASS: SHA512-CRYPT synthetic credential accepted by Dovecot and Stalwart; alias delivery.")
    print("PASS: real Dovecot Maildir to pinned Stalwart via IMAP, folders/dates/flags, duplicates, 8MiB attachment hashes, deleted skip, delta/idempotency.")
    print("Not Vandelay, CWP account/database extraction, production migration, SMTP queue or backup/restore.")

def login_ready(port):
    with connect(port):
        return True

if __name__=="__main__":
    main()
