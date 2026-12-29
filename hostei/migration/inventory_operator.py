"""Operator read-only local inventory helper; no source-facing endpoint.
Protected config/token mounted to UID2000 isolated container. Only exact
approved account, exact target peer/TLS pin, bounded folders and read-only IMAP.
Outputs metadata-only JSON to protected stdout redirected by operator.
"""
import json,os,stat,time,re,pathlib
from envelope_receiver import LocalJmap
from local_imap_append import connect,mailbox_paths,require
from uid_inventory_lab import folder

def load(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_mode&0o077==0 and st.st_size<=65536)
        return json.load(f)

def main():
    cfg=load("/run/migration/config.json");token=load("/run/migration/token.json")
    require(set(token)=={"id","secret"} and token["secret"].startswith("API_"))
    require(cfg["accounts"]==[token["id"]] and set(cfg["account_usernames"])=={token["id"]})
    require(time.time()<cfg["expires"]<=time.time()+90*60)
    require(cfg["inventory_read_only"] is True and type(cfg["max_messages"])==int and 0<cfg["max_messages"]<=1047)
    c=LocalJmap(cfg,"Bearer "+token["secret"])
    require(c.aid==token["id"])
    mailboxes=c.call("Mailbox/get",{})["list"];paths=mailbox_paths(mailboxes)
    require(len(mailboxes)<=500 and sum(r["totalEmails"] for r in mailboxes)<=cfg["max_messages"])
    output=[];i=connect(c,cfg)
    try:
        for box in mailboxes:
            require(time.time()<cfg["expires"])
            boxid=box["id"]
            rows=list(folder(i,c.aid,boxid,paths[boxid],{"accountId":c.aid,"mailboxId":boxid,"readOnly":True,"expires":cfg["expires"]}))
            require(len(rows)==box["totalEmails"])
            output.extend(rows);require(len(output)<=cfg["max_messages"])
        # No raw MIME, passwords, secret or message subjects in output.
        print(json.dumps({"accountId":c.aid,"mailboxes":[{"id":b["id"],"name":b["name"],"role":b.get("role"),"parentId":b.get("parentId"),"isSubscribed":b["isSubscribed"],"totalEmails":b["totalEmails"]} for b in mailboxes],"inventory":output},separators=(",",":"),ensure_ascii=True))
    finally:
        try:i.logout()
        except Exception:pass
if __name__=="__main__":
    try:main()
    except BaseException:
        import sys
        print("INVENTORY_STOPPED",file=sys.stderr);sys.exit(1)
