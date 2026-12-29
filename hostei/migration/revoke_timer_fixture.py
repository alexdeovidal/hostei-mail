"""CI-only real loopback Stalwart API-key revocation via transient timer.
Never accepts real credentials, URLs or account data. Actual callback does not
assert gateway absence: separate fixture performs deny checks and teardown.
"""
import json,os,pathlib,re,stat,sys,time
from jmap_stream_ci import Jmap,check
from scoped_key_ci import raw,method
def main():
    check(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted" and os.geteuid()==0,"fixture only")
    check(len(sys.argv)==2,"fixture config")
    p=pathlib.Path(sys.argv[1])
    check(p.is_absolute() and p.resolve()==p and p.name=="revoke.json" and p.parent.name=="timer-revoke","fixture path")
    d=os.open(p.parent,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
    try:
        ds=os.fstat(d);check(ds.st_uid==0 and stat.S_ISDIR(ds.st_mode) and not ds.st_mode&0o022,"private fixture directory")
        f=os.open(p.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=d)
        with os.fdopen(f) as src:
            st=os.fstat(src.fileno());check(st.st_uid==0 and stat.S_ISREG(st.st_mode) and not st.st_mode&0o077 and 0<st.st_size<=4096,"private fixture config")
            cfg=json.load(src)
        check(set(cfg)=={"windowId","accounts"} and cfg["windowId"]=="synthetic-storage-ambiguous","strict fixture ID")
        check(type(cfg["accounts"]) is list and len(cfg["accounts"])==2 and all(type(x) is dict and set(x)=={"accountId","keyId"} and all(type(v) is str and re.fullmatch("[A-Za-z0-9_-]{1,128}",v) for v in x.values()) for x in cfg["accounts"]),"exact two fixture keys")
        a=Jmap("alice@example.org");b=Jmap("bob@example.org")
        accounts_match={x["accountId"] for x in cfg["accounts"]}=={a.aid,b.aid}
        distinct_pairs=len({(x["accountId"],x["keyId"]) for x in cfg["accounts"]})
        print("SYNTHETIC_REVOKE_SCOPE",{"accountsMatch":accounts_match,"distinctAccountKeyPairs":distinct_pairs,"distinctBareKeyIds":len({x["keyId"] for x in cfg["accounts"]})},flush=True)
        check(accounts_match and distinct_pairs==2,"fixture account scope")
        admin=raw("Basic YWRtaW46Ym9vdHN0cmFwLXNlY3JldA==");admin.api=a.api
        count=0
        for x in cfg["accounts"]:
            q={"accountId":x["accountId"],"ids":[x["keyId"]],"properties":["id"]}
            before=method(admin,"x:ApiKey/get",q)
            print("SYNTHETIC_APIKEY_GET_BEFORE",{"method":before[0],"fields":sorted(before[1]),"accountMatch":before[1].get("accountId")==x["accountId"],"count":len(before[1].get("list",[]))},flush=True)
            check(before[0]=="x:ApiKey/get" and before[1].get("accountId")==x["accountId"] and before[1].get("list")==[{"id":x["keyId"]}] and not before[1].get("notFound"),"exact pre-revoke key ID readback")
            out=method(admin,"x:ApiKey/set",{"accountId":x["accountId"],"destroy":[x["keyId"]]})
            check(out[0]=="x:ApiKey/set" and out[1].get("destroyed")==[x["keyId"]],"exact synthetic revocation acknowledgement")
            after=method(admin,"x:ApiKey/get",q)
            print("SYNTHETIC_APIKEY_GET_AFTER",{"method":after[0],"fields":sorted(after[1]),"accountMatch":after[1].get("accountId")==x["accountId"],"listCount":len(after[1].get("list",[])),"notFoundCount":len(after[1].get("notFound",[]))},flush=True)
            check(after[0]=="x:ApiKey/get" and after[1].get("accountId")==x["accountId"] and after[1].get("list")==[] and after[1].get("notFound")==[x["keyId"]],"exact independent key notFound readback")
            count+=1
        check(Jmap("alice@example.org").aid==a.aid and Jmap("bob@example.org").aid==b.aid,"original login unchanged")
        payload=json.dumps({"windowId":cfg["windowId"],"revoked":count,"originalLoginUnchanged":True,"readbackNotFound":count,"finishedNs":time.time_ns()},sort_keys=True).encode()
        fd=os.open("receipt.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444,dir_fd=d)
        try:
            os.fchmod(fd,0o444)
            check(os.write(fd,payload)==len(payload),"receipt write")
            os.fsync(fd)
        finally:os.close(fd)
        os.fsync(d)
        print("SYNTHETIC_TIMER_REVOKED_TWO",flush=True)
    finally:os.close(d)
if __name__=="__main__":
    main()
