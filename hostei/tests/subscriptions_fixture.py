"""Synthetic empty folder/subscription reference fixture. No real account access."""
import imaplib
import re
import subprocess
from s3_smoke import assert_runner,repeat_until

HOST="127.0.0.1"
SOURCE_PORT=21143
DEST_PORT=22143
SOURCE_USER="migrate@example.org"
SOURCE_PW="synthetic-Migration-Auth-2026!"
DEST_USER="alice@example.org"
DEST_PW="test-pass-123"
FOLDERS={"INBOX","Sent","Drafts","Trash","Projects","Projects/2025"}
SUBSCRIBED={"INBOX","Sent","Projects/2025"}
LIST_ROW=re.compile(rb'^\(([^)]*)\)\s+("[^"]*"|NIL)\s+(.+)$',re.I)

def login(port,user,password):
    m=imaplib.IMAP4(HOST,port,timeout=20)
    try:
        m.login(user,password)
    except BaseException:
        m.shutdown()
        raise
    return m

def ready(port,user,password):
    with login(port,user,password):
        return True

def names(client,subscriptions=False):
    typ,rows=client.lsub() if subscriptions else client.list()
    assert typ=="OK"
    result=set()
    for row in rows:
        if row is None:
            continue
        match=LIST_ROW.match(row)
        assert match,row
        flags=match.group(1).lower().split()
        if b"\\noselect" in flags:
            continue
        delim=match.group(2)
        assert delim in (b'"/"',b"NIL"), "Unexpected hierarchy delimiter"
        name=match.group(3)
        if name.startswith(b'"'):
            assert name.endswith(b'"')
            name=name[1:-1].replace(b'\\"',b'"').replace(b"\\\\",b"\\")
        decoded=name.decode("ascii")
        result.add("INBOX" if decoded.lower()=="inbox" else decoded)
    return result

def apply_subscriptions(client,scope,wanted):
    changes=0
    actual=names(client,True)
    for folder in sorted(scope):
        if folder in wanted and folder not in actual:
            assert client.subscribe(folder)[0]=="OK",folder
            changes+=1
        elif folder not in wanted and folder in actual:
            assert client.unsubscribe(folder)[0]=="OK",folder
            changes+=1
    assert (names(client,True)&scope)==wanted
    return changes

def sync(src,dst):
    source_selectable=names(src)
    source_subscriptions=names(src,True)&source_selectable
    target=names(dst)
    changes=0
    for folder in sorted(source_selectable,key=lambda f:(f.count("/"),f)):
        if folder not in target:
            assert dst.create(folder)[0]=="OK",folder
            changes+=1
    changes+=apply_subscriptions(dst,source_selectable,source_subscriptions)
    assert source_selectable<=names(dst)
    return changes

def verify(src,dst):
    assert FOLDERS<=names(src) and FOLDERS<=names(dst)
    assert names(src,True)&FOLDERS==SUBSCRIBED
    assert names(dst,True)&FOLDERS==SUBSCRIBED
    for folder in sorted(FOLDERS):
        for client in (src,dst):
            typ,count=client.select(folder,readonly=True)
            assert typ=="OK" and int(count[0])==0,folder

def main():
    assert_runner()
    repeat_until(lambda:ready(SOURCE_PORT,SOURCE_USER,SOURCE_PW),seconds=60)
    repeat_until(lambda:ready(DEST_PORT,DEST_USER,DEST_PW),seconds=60)
    with login(SOURCE_PORT,SOURCE_USER,SOURCE_PW) as src, login(DEST_PORT,DEST_USER,DEST_PW) as dst:
        for folder in sorted(FOLDERS-{"INBOX"},key=lambda f:(f.count("/"),f)):
            if folder not in names(src):
                assert src.create(folder)[0]=="OK",folder
        apply_subscriptions(src,FOLDERS,SUBSCRIBED)
        assert names(src)==FOLDERS, "Synthetic source has unexplained folders"
        # Do not delete unrelated default target folders or subscriptions.
        extras_before=names(dst)-FOLDERS
        extra_subs_before=names(dst,True)-FOLDERS
        sync(src,dst)
        verify(src,dst)
        assert extras_before<=names(dst)
        assert names(dst,True)-FOLDERS==extra_subs_before
        assert sync(src,dst)==0
    subprocess.run(["docker","restart","hostei-subscription-dest"],check=True,timeout=120)
    repeat_until(lambda:ready(DEST_PORT,DEST_USER,DEST_PW),seconds=60)
    with login(SOURCE_PORT,SOURCE_USER,SOURCE_PW) as src, login(DEST_PORT,DEST_USER,DEST_PW) as dst:
        verify(src,dst)
        assert sync(src,dst)==0
    print("PASS: Dovecot Maildir -> exact hardened Stalwart; six selectable empty folders incl Sent/Drafts/Trash/nested, three subscriptions and three unsubscribed, idempotent repeated copy and restart persistence. Target-only defaults retained.")
    print("Reference IMAP fixture only, not Vandelay, actual CWP, account hash migration, or client mail.")

if __name__=="__main__":
    main()
